//! The lattice ring and matrix (R6, R7, AC7 matrix part, AC16): NTT against a schoolbook
//! product, the matrix against the Python reference, and no floating point.
use rand::rngs::ChaCha20Rng;
use rand::{RngExt, SeedableRng};
use wardens_crypto::Fp;
use wardens_crypto::lattice::{
    D, Matrix, PSI, Poly, ZETAS, ZETAS_INV, intt, kat, matrix_seed, ntt, pointwise_acc,
};

fn random_poly(rng: &mut ChaCha20Rng) -> Poly {
    core::array::from_fn(|_| Fp::from_u64_reduced(rng.random()))
}

/// `a·b mod X^256 + 1`, quadratic.
fn schoolbook(a: &Poly, b: &Poly) -> Poly {
    let mut c = [Fp::ZERO; D];
    for (i, x) in a.iter().enumerate() {
        for (j, y) in b.iter().enumerate() {
            let k = i + j;
            if k < D {
                c[k] += *x * *y;
            } else {
                c[k - D] -= *x * *y;
            }
        }
    }
    c
}

#[test]
fn psi_is_a_primitive_512th_root() {
    assert_eq!(PSI.pow(256), -Fp::ONE);
    assert_eq!(PSI.pow(512), Fp::ONE);
    for k in 0..D {
        let e = u64::from((k as u8).reverse_bits());
        assert_eq!(ZETAS[k], PSI.pow(e), "ZETAS[{k}]");
        assert_eq!(ZETAS[k] * ZETAS_INV[k], Fp::ONE, "ZETAS_INV[{k}]");
    }
}

#[test]
fn ntt_round_trips() {
    let mut rng = ChaCha20Rng::seed_from_u64(1);
    let top = Fp::from_canonical(wardens_crypto::P - 1).unwrap();
    let mut cases = vec![[Fp::ZERO; D], [top; D]];
    cases.extend((0..20).map(|_| random_poly(&mut rng)));
    for a in cases {
        let mut x = a;
        ntt(&mut x);
        intt(&mut x);
        assert_eq!(x, a);
    }
}

#[test]
fn ntt_multiplies_negacyclically() {
    let mut rng = ChaCha20Rng::seed_from_u64(2);
    for _ in 0..8 {
        let (a, b, d) = (
            random_poly(&mut rng),
            random_poly(&mut rng),
            random_poly(&mut rng),
        );
        let mut want = schoolbook(&a, &b);
        for (w, x) in want.iter_mut().zip(d.iter()) {
            *w += *x;
        }
        let (mut ah, mut bh, mut acc) = (a, b, d);
        ntt(&mut ah);
        ntt(&mut bh);
        ntt(&mut acc);
        pointwise_acc(&mut acc, &ah, &bh);
        intt(&mut acc);
        assert_eq!(acc, want);
    }
    // X · X^255 = X^256 = −1.
    let (mut x, mut y) = ([Fp::ZERO; D], [Fp::ZERO; D]);
    x[1] = Fp::ONE;
    y[D - 1] = Fp::ONE;
    let mut acc = [Fp::ZERO; D];
    ntt(&mut x);
    ntt(&mut y);
    pointwise_acc(&mut acc, &x, &y);
    intt(&mut acc);
    let mut want = [Fp::ZERO; D];
    want[0] = -Fp::ONE;
    assert_eq!(acc, want);
}

#[test]
fn matrix_matches_the_reference() {
    assert_eq!(kat::check(), Ok(()));
}

#[test]
fn kat_vectors_match_the_python_reference() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let out = std::process::Command::new("python3")
        .args([
            "-I",
            &format!("{dir}/scripts/lattice_ref.py"),
            "--check",
            &format!("{dir}/src/lattice/kat_vectors.rs"),
        ])
        .output()
        .expect("python3 runs");
    assert!(
        out.status.success(),
        "lattice_ref.py --check failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn matrices_differ_across_elections() {
    let (e1, e2) = ([1u8; 32], [2u8; 32]);
    assert_ne!(matrix_seed(&e1, 0), matrix_seed(&e2, 0));
    assert_ne!(matrix_seed(&e1, 0), matrix_seed(&e1, 1));
    let (m1, m2) = (
        Matrix::for_election(&e1).unwrap(),
        Matrix::for_election(&e2).unwrap(),
    );
    assert_eq!(m1.a_hat().len(), 5 * 18);
    assert_eq!(m1.b_hat().len(), 18);
    for (x, y) in m1.a_hat().iter().zip(m2.a_hat()) {
        assert_ne!(x, y);
    }
    for (x, y) in m1.b_hat().iter().zip(m2.b_hat()) {
        assert_ne!(x, y);
    }
    assert_eq!(Matrix::for_election(&e1).unwrap(), m1);
}

/// No `f32` or `f64` type or literal suffix in the lattice module (AC16).
#[test]
fn no_float_in_lattice() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src/lattice");
    let mut files = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "rs") {
            continue;
        }
        files += 1;
        let src = std::fs::read_to_string(&path).unwrap();
        let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
        for float in ["f32", "f64"] {
            for (at, _) in src.match_indices(float) {
                let before = src[..at].chars().next_back();
                let after = src[at + 3..].chars().next();
                assert!(
                    before.is_some_and(|c| c.is_ascii_alphabetic()) || after.is_some_and(ident),
                    "{} uses {float}",
                    path.display()
                );
            }
        }
    }
    assert!(files >= 5, "found {files} lattice sources");
}
