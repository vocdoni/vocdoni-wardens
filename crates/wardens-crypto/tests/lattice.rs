//! The lattice ring and matrix (R6, R7, AC7 matrix part, AC16): NTT against a schoolbook
//! product, the matrix against the Python reference, and no floating point.
use rand::rngs::ChaCha20Rng;
use rand::{RngExt, SeedableRng};
use std::sync::OnceLock;

use wardens_crypto::lattice::{
    AggregateError, BOUND, CDT, Commitment, CommitmentSum, D, LatticeError, MAX_LANES, Matrix,
    Opening, OpeningSum, PROFILE_ID, PROFILE_LEN, PSI, Poly, R_BYTES, R_LEN, RANK, ROWS, T0_LEN,
    ZETAS, ZETAS_INV, check, check_aggregate, commit, decode_r, expand_r, intt, kat, matrix_seed,
    ntt, opens, pointwise_acc, profile_bytes,
};
use wardens_crypto::{
    CT_LEN, Fp, P, SHAKE_KIND_CT_MASK, SHAKE_KIND_SEED, SharedKey, h, lattice_seed, mask_ct,
    seed_header,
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

fn matrix() -> &'static Matrix {
    static M: OnceLock<Matrix> = OnceLock::new();
    M.get_or_init(|| Matrix::for_election(&[0x11; 32]).unwrap())
}

fn fps(v: &[u64]) -> Vec<Fp> {
    v.iter().map(|&x| Fp::from_canonical(x).unwrap()).collect()
}

fn seed(i: u32) -> [u8; 32] {
    let mut s = [0x5a; 32];
    s[..4].copy_from_slice(&i.to_le_bytes());
    s
}

/// `(commitment, opening)` of `s` under the seed's `r`.
fn committed(s: &[u64], seed: &[u8; 32]) -> (Commitment, Opening) {
    let r = expand_r(seed);
    let c = commit(matrix(), &fps(s), &r).unwrap();
    let o = check(matrix(), seed, &c).unwrap();
    (c, o)
}

/// Sums of `n` openings with 3 lanes: `(S, R, Σ commitments)`.
fn aggregate(n: u32) -> (Vec<Fp>, Vec<i64>, CommitmentSum) {
    let (mut cs, mut os) = (CommitmentSum::new(3), OpeningSum::new(3));
    for i in 0..n {
        let v = u64::from(i);
        let (c, o) = committed(&[v, v + 1, P - 1 - v], &seed(i));
        cs.add(&c).unwrap();
        os.add(&o).unwrap();
    }
    assert_eq!(os.count(), u64::from(n));
    let r = decode_r(&os.encode_r().unwrap()).unwrap();
    (os.s().to_vec(), r, cs)
}

/// The two equations of `check_aggregate` without its norm bound.
fn equations_hold(m: &Matrix, s: &[Fp], r: &[i64], sum: &CommitmentSum) -> bool {
    let mut r_hat = vec![[Fp::ZERO; D]; RANK];
    for (poly, coeffs) in r_hat.iter_mut().zip(r.chunks(D)) {
        for (x, c) in poly.iter_mut().zip(coeffs) {
            *x = Fp::from_signed(*c);
        }
        ntt(poly);
    }
    let mut t0 = Vec::new();
    for row in m.a_hat().chunks(RANK) {
        let mut acc = [Fp::ZERO; D];
        for (a, x) in row.iter().zip(&r_hat) {
            pointwise_acc(&mut acc, a, x);
        }
        t0.extend_from_slice(&acc);
    }
    let mut u = [Fp::ZERO; D];
    for (b, x) in m.b_hat().iter().zip(&r_hat) {
        pointwise_acc(&mut u, b, x);
    }
    intt(&mut u);
    t0 == sum.t0
        && s.iter()
            .zip(&sum.t1)
            .zip(&u)
            .all(|((s, t), u)| *s == *t - *u)
}

#[test]
fn cdt_matches_the_generator() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let out = std::process::Command::new("python3")
        .args([
            "-I",
            &format!("{dir}/scripts/gen_cdt.py"),
            "--check",
            &format!("{dir}/src/lattice/cdt.rs"),
        ])
        .output()
        .expect("python3 runs");
    assert!(
        out.status.success(),
        "gen_cdt.py --check failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn kat_check_passes() {
    assert_eq!(kat::check(), Ok(()));
}

#[test]
fn sampler_outputs_stay_in_bound() {
    for i in 0..40 {
        let r = expand_r(&seed(i));
        assert_eq!(r.len(), R_LEN);
        assert!(r.iter().all(|x| (-127..=127).contains(x)), "seed {i}");
        assert_eq!(*r, *expand_r(&seed(i)));
        assert_ne!(*r, *expand_r(&seed(i + 1000)));
    }
}

/// χ² over `|x| ≤ 24` with both tails pooled: 51 bins, 50 degrees of freedom.
#[test]
fn sampler_frequencies_match_the_table() {
    const N: usize = 1_000_000;
    let mut obs = [0u64; 51];
    let mut drawn = 0;
    'outer: for i in 0.. {
        for x in expand_r(&seed(i)).iter() {
            let bin = match *x {
                x if x < -24 => 49,
                x if x > 24 => 50,
                x => (x + 24) as usize,
            };
            obs[bin] += 1;
            drawn += 1;
            if drawn == N {
                break 'outer;
            }
        }
    }
    let to_f =
        |t: &[u64; 3]| (t[2] as f64) * 2f64.powi(128) + (t[1] as f64) * 2f64.powi(64) + t[0] as f64;
    let mut cdf: Vec<f64> = vec![0.0];
    cdf.extend(CDT.iter().map(|t| to_f(t) / 2f64.powi(192)));
    cdf.push(1.0);
    let mass = |x: i32| cdf[(x + 128) as usize] - cdf[(x + 127) as usize];
    let mut exp = [0f64; 51];
    for x in -127..=127 {
        let bin = if x < -24 {
            49
        } else if x > 24 {
            50
        } else {
            (x + 24) as usize
        };
        exp[bin] += mass(x) * N as f64;
    }
    let chi2: f64 = obs
        .iter()
        .zip(&exp)
        .map(|(o, e)| (*o as f64 - e).powi(2) / e)
        .sum();
    // Upper tail of χ² with 2k degrees of freedom: e^-y Σ_{i<k} y^i / i!, y = χ²/2.
    let y = chi2 / 2.0;
    let (mut term, mut sum) = (1.0f64, 1.0f64);
    for i in 1..25 {
        term *= y / f64::from(i);
        sum += term;
    }
    let p = (-y).exp() * sum;
    assert!(p > 1e-6, "chi2 = {chi2}, p = {p}");
}

#[test]
fn mask_kind_differs_from_every_used_kind() {
    assert_eq!(SHAKE_KIND_CT_MASK, 0x10);
    for used in [
        0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    ] {
        assert_ne!(SHAKE_KIND_CT_MASK, used);
    }
}

/// Python's `hashlib.shake_256` over the same 68 bytes.
const PINNED_MASK: [u8; 16] = [
    0x01, 0xa4, 0x5f, 0x39, 0xa1, 0xd9, 0xf8, 0x98, 0xef, 0x19, 0xd4, 0x99, 0xb6, 0xcc, 0x68, 0x95,
];

/// The stream is SHAKE256 of the 68 bytes written out here (stored rows depend on it), its own
/// inverse, and another one for another key, digest or index.
#[test]
fn the_ciphertext_mask_is_pinned() {
    use shake::{ExtendableOutput, Shake256, Update, XofReader};
    let (key, digest) = ([0x51; 32], [0x52; 32]);
    let stream = |k: [u8; 32], d: [u8; 32], i: u8| {
        let mut ct = [0u8; CT_LEN];
        mask_ct(&k, &d, i, &mut ct);
        ct
    };
    let base = stream(key, digest, 3);
    let mut x = Shake256::default();
    x.update(&[&[0x76, 0x02, 0x10, 3][..], &key, &digest].concat());
    let mut want = [0u8; CT_LEN];
    x.finalize_xof().read(&mut want);
    assert_eq!(base, want);
    assert_eq!(base[..16], PINNED_MASK);
    assert_ne!(base, stream([0x50; 32], digest, 3));
    assert_ne!(base, stream(key, [0x53; 32], 3));
    assert_ne!(base, stream(key, digest, 4));
    let plain: [u8; CT_LEN] = std::array::from_fn(|k| k as u8);
    let mut ct = plain;
    mask_ct(&key, &digest, 3, &mut ct);
    assert_ne!(ct, plain);
    mask_ct(&key, &digest, 3, &mut ct);
    assert_eq!(ct, plain);
}

/// Cost of one mask (`cargo test --release -p wardens-crypto --test lattice -- --ignored
/// mask_cost --nocapture`).
#[test]
#[ignore = "a measurement"]
fn mask_cost() {
    let mut ct = [0u8; CT_LEN];
    let n = 200_000u32;
    let t = std::time::Instant::now();
    for k in 0..n {
        mask_ct(&[k as u8; 32], &[7; 32], 1, &mut ct);
    }
    println!("{:?} per ciphertext ({})", t.elapsed() / n, ct[0]);
}

#[test]
fn seed_kind_differs_from_every_used_kind() {
    assert_eq!(SHAKE_KIND_SEED, 0x06);
    for used in [
        0x02, 0x03, 0x04, 0x05, 0x07, 0x08, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
    ] {
        assert_ne!(SHAKE_KIND_SEED, used);
    }
    assert_eq!(seed_header(3), [0x76, 0x02, 0x06, 3]);
    let (k, ctx) = (SharedKey::from_bytes([0x33; 32]), [0x44; 32]);
    assert_ne!(*lattice_seed(&k, &ctx, 3), *lattice_seed(&k, &ctx, 4));
    assert_ne!(
        *lattice_seed(&k, &ctx, 3),
        *lattice_seed(&SharedKey::from_bytes([0x34; 32]), &ctx, 3)
    );
    assert_ne!(
        *lattice_seed(&k, &ctx, 3),
        *lattice_seed(&k, &[0x45; 32], 3)
    );
}

#[test]
fn commit_then_check_opens() {
    for lanes in [1, 3, MAX_LANES] {
        let s: Vec<u64> = (0..lanes as u64).map(|l| l * 1000 + 7).collect();
        let (c, o) = committed(&s, &seed(9));
        assert_eq!((c.t0.len(), c.t1.len()), (T0_LEN, lanes));
        assert_eq!(*o.s, fps(&s));
        assert_eq!(*o.r, *expand_r(&seed(9)));
        assert!(opens(matrix(), &seed(9), &c.t0));
    }
}

#[test]
fn check_refuses_a_changed_t0() {
    let (c, _) = committed(&[1, 2, 3], &seed(1));
    for at in [0, 777, T0_LEN - 1] {
        let mut bad = c.clone();
        bad.t0[at] += Fp::ONE;
        assert!(check(matrix(), &seed(1), &bad).is_none(), "t0[{at}]");
        assert!(!opens(matrix(), &seed(1), &bad.t0));
    }
    let mut short = c.clone();
    short.t0.pop();
    assert!(check(matrix(), &seed(1), &short).is_none());
    assert!(!opens(matrix(), &seed(1), &short.t0));
}

#[test]
fn check_with_another_seed_fails() {
    let (c, _) = committed(&[1, 2, 3], &seed(1));
    assert!(check(matrix(), &seed(2), &c).is_none());
    assert!(!opens(matrix(), &seed(2), &c.t0));
}

#[test]
fn altered_t1_opens_to_a_shifted_share() {
    let (mut c, _) = committed(&[1, 2, 3], &seed(1));
    c.t1[1] += Fp::from_signed(5);
    let o = check(matrix(), &seed(1), &c).unwrap();
    assert_eq!(*o.s, fps(&[1, 7, 3]));
}

#[test]
fn commitment_decoding_is_strict() {
    let (c, _) = committed(&[1, 2, 3], &seed(1));
    let mut bytes = Vec::new();
    c.write(&mut bytes);
    assert_eq!(bytes.len(), Commitment::byte_len(3));
    assert_eq!(Commitment::read(&bytes, 3).unwrap(), c);
    assert_eq!(Commitment::read(&bytes[1..], 3), Err(LatticeError::Length));
    let mut long = bytes.clone();
    long.push(0);
    assert_eq!(Commitment::read(&long, 3), Err(LatticeError::Length));
    assert_eq!(Commitment::read(&bytes, 2), Err(LatticeError::Length));
    assert_eq!(Commitment::read(&[], 0), Err(LatticeError::Lanes));
    assert_eq!(
        Commitment::read(&vec![0; Commitment::byte_len(MAX_LANES + 1)], MAX_LANES + 1),
        Err(LatticeError::Lanes)
    );
    for at in [0, T0_LEN - 1, T0_LEN, T0_LEN + 2] {
        for word in [P, u64::MAX] {
            let mut bad = bytes.clone();
            bad[8 * at..8 * at + 8].copy_from_slice(&word.to_le_bytes());
            assert_eq!(Commitment::read(&bad, 3), Err(LatticeError::NonCanonical));
        }
    }
}

#[test]
fn another_elections_matrix_fails_the_check() {
    let (c, _) = committed(&[1, 2, 3], &seed(1));
    let other = Matrix::for_election(&[0x12; 32]).unwrap();
    assert!(check(&other, &seed(1), &c).is_none());
    assert!(!opens(&other, &seed(1), &c.t0));
}

#[test]
fn commit_validates_its_inputs() {
    let m = matrix();
    let mut r = expand_r(&seed(1)).to_vec();
    r[0] = 127;
    r[R_LEN - 1] = -127;
    assert!(commit(m, &fps(&[1]), &r).is_ok());
    r[5] = i8::MIN;
    assert_eq!(commit(m, &fps(&[1]), &r), Err(LatticeError::Bound));
    r[5] = 0;
    assert_eq!(commit(m, &fps(&[1]), &r[1..]), Err(LatticeError::Length));
    assert_eq!(commit(m, &[], &r), Err(LatticeError::Lanes));
    assert_eq!(
        commit(m, &[Fp::ONE; MAX_LANES + 1], &r),
        Err(LatticeError::Lanes)
    );
}

#[test]
fn opening_sum_refuses_bad_openings_and_stays_unchanged() {
    let (_, o) = committed(&[1, 2, 3], &seed(1));
    let mut sum = OpeningSum::new(3);
    sum.add(&o).unwrap();
    let before = (sum.s().to_vec(), sum.encode_r().unwrap(), sum.count());
    let mut bad = Opening {
        s: o.s.clone(),
        r: o.r.clone(),
    };
    bad.r[R_LEN - 1] = i8::MIN;
    assert_eq!(sum.add(&bad), Err(LatticeError::Bound));
    bad.r[R_LEN - 1] = 0;
    bad.s.pop();
    assert_eq!(sum.add(&bad), Err(LatticeError::Lanes));
    bad.s.push(Fp::ONE);
    bad.r.pop();
    assert_eq!(sum.add(&bad), Err(LatticeError::Length));
    assert_eq!(
        (sum.s().to_vec(), sum.encode_r().unwrap(), sum.count()),
        before
    );
}

#[test]
fn aggregate_of_openings_checks() {
    for n in [1, 2, 6] {
        let (s, r, cs) = aggregate(n);
        assert_eq!(check_aggregate(matrix(), &s, &r, &cs, u64::from(n)), Ok(()));
    }
}

#[test]
fn aggregate_with_a_wrong_s_is_refused() {
    let (mut s, r, cs) = aggregate(3);
    s[2] += Fp::ONE;
    assert_eq!(
        check_aggregate(matrix(), &s, &r, &cs, 3),
        Err(AggregateError::Message)
    );
}

#[test]
fn aggregate_with_a_wrong_r_is_refused() {
    let (s, mut r, cs) = aggregate(3);
    r[1000] += 1;
    assert_eq!(
        check_aggregate(matrix(), &s, &r, &cs, 3),
        Err(AggregateError::Commitment)
    );
    let (s, r, mut cs) = aggregate(3);
    cs.t0[0] += Fp::ONE;
    assert_eq!(
        check_aggregate(matrix(), &s, &r, &cs, 3),
        Err(AggregateError::Commitment)
    );
}

#[test]
fn aggregate_bound_is_inclusive() {
    let m = matrix();
    let (mut cs, mut os) = (CommitmentSum::new(1), OpeningSum::new(1));
    for i in 0..2 {
        let mut r = expand_r(&seed(i)).to_vec();
        r[0] = 127;
        let s = fps(&[u64::from(i) + 1]);
        let c = commit(m, &s, &r).unwrap();
        cs.add(&c).unwrap();
        os.add(&Opening {
            s: s.into(),
            r: r.into(),
        })
        .unwrap();
    }
    let mut r = decode_r(&os.encode_r().unwrap()).unwrap();
    assert_eq!(r[0], 254);
    assert_eq!(check_aggregate(m, os.s(), &r, &cs, 2), Ok(()));
    r[0] = 255;
    assert_eq!(
        check_aggregate(m, os.s(), &r, &cs, 2),
        Err(AggregateError::Bound)
    );
    r[0] = -255;
    assert_eq!(
        check_aggregate(m, os.s(), &r, &cs, 2),
        Err(AggregateError::Bound)
    );
}

/// Solves `[A; b]·z = 0` per NTT slot: the last 12 columns of `z` are chosen, the first six follow
/// from the invertible first block.
fn kernel_vector(m: &Matrix) -> Vec<i64> {
    const B: usize = ROWS + 1;
    let rows: Vec<&[Poly]> = m.a_hat().chunks(RANK).chain([m.b_hat()]).collect();
    let mut z_hat = vec![[Fp::ZERO; D]; RANK];
    for (c, poly) in z_hat.iter_mut().enumerate().skip(B) {
        poly[c % D] = Fp::ONE;
        ntt(poly);
    }
    for e in 0..D {
        // [H | −G·z_rest] at slot e, then Gauss-Jordan.
        let mut aug = [[Fp::ZERO; B + 1]; B];
        for (r, row) in rows.iter().enumerate() {
            for c in 0..B {
                aug[r][c] = row[c][e];
            }
            for c in B..RANK {
                aug[r][B] -= row[c][e] * z_hat[c][e];
            }
        }
        for col in 0..B {
            let p = (col..B).find(|&r| aug[r][col] != Fp::ZERO).unwrap();
            aug.swap(col, p);
            let inv = aug[col][col].inverse().unwrap();
            for x in aug[col].iter_mut() {
                *x *= inv;
            }
            for r in 0..B {
                if r != col {
                    let f = aug[r][col];
                    let pivot = aug[col];
                    for (x, y) in aug[r].iter_mut().zip(pivot) {
                        *x -= f * y;
                    }
                }
            }
        }
        for c in 0..B {
            z_hat[c][e] = aug[c][B];
        }
    }
    let mut z = Vec::with_capacity(R_LEN);
    for mut poly in z_hat {
        intt(&mut poly);
        z.extend(poly.iter().map(|x| {
            let v = x.value();
            if v > (P - 1) / 2 {
                v as i64 - P as i64
            } else {
                v as i64
            }
        }));
    }
    z
}

#[test]
fn long_kernel_vector_is_refused_by_the_bound() {
    let m = matrix();
    let (s, r, cs) = aggregate(2);
    let z = kernel_vector(m);
    assert!(z.iter().any(|x| x.unsigned_abs() > 1 << 40));
    let long: Vec<i64> = r.iter().zip(&z).map(|(a, b)| a + b).collect();
    assert!(equations_hold(m, &s, &r, &cs));
    assert!(equations_hold(m, &s, &long, &cs));
    assert_eq!(
        check_aggregate(m, &s, &long, &cs, 2),
        Err(AggregateError::Bound)
    );
}

#[test]
fn bound_guard_refuses_a_count_beyond_half_p() {
    let (s, r, cs) = (vec![Fp::ZERO; 2], vec![0i64; R_LEN], CommitmentSum::new(2));
    let top = (P - 1) / 2 / 127;
    assert_eq!(check_aggregate(matrix(), &s, &r, &cs, top), Ok(()));
    for count in [top + 1, u64::MAX] {
        assert_eq!(
            check_aggregate(matrix(), &s, &r, &cs, count),
            Err(AggregateError::Bound)
        );
    }
}

#[test]
fn empty_aggregate_checks() {
    let (s, mut r, cs) = (vec![Fp::ZERO; 2], vec![0i64; R_LEN], CommitmentSum::new(2));
    assert_eq!(check_aggregate(matrix(), &s, &r, &cs, 0), Ok(()));
    let empty = OpeningSum::new(2);
    assert_eq!(empty.count(), 0);
    assert_eq!(empty.encode_r().unwrap(), vec![0u8; R_BYTES]);
    r[5] = 1;
    assert_eq!(
        check_aggregate(matrix(), &s, &r, &cs, 0),
        Err(AggregateError::Bound)
    );
}

#[test]
fn aggregate_refuses_wrong_lengths() {
    let (s, r, cs) = aggregate(1);
    let m = matrix();
    assert_eq!(
        check_aggregate(m, &s[1..], &r, &cs, 1),
        Err(AggregateError::Length)
    );
    assert_eq!(
        check_aggregate(m, &s, &r[1..], &cs, 1),
        Err(AggregateError::Length)
    );
    let mut short = cs.clone();
    short.t0.pop();
    assert_eq!(
        check_aggregate(m, &s, &r, &short, 1),
        Err(AggregateError::Length)
    );
    let (none, empty) = (Vec::<Fp>::new(), CommitmentSum::new(0));
    assert_eq!(
        check_aggregate(m, &none, &r, &empty, 1),
        Err(AggregateError::Length)
    );
}

#[test]
fn aggregate_r_at_the_i32_extremes_is_refused() {
    let (s, r, cs) = aggregate(2);
    for x in [i32::MIN, i32::MAX] {
        let mut bytes = Vec::with_capacity(R_BYTES);
        for (t, v) in r.iter().enumerate() {
            let v = if t == 17 { x } else { *v as i32 };
            bytes.extend_from_slice(&v.to_le_bytes());
        }
        let decoded = decode_r(&bytes).unwrap();
        assert_eq!(decoded[17], i64::from(x));
        assert_eq!(
            check_aggregate(matrix(), &s, &decoded, &cs, 2),
            Err(AggregateError::Bound)
        );
    }
    let mut r = r;
    r[0] = i64::MIN;
    assert_eq!(
        check_aggregate(matrix(), &s, &r, &cs, 2),
        Err(AggregateError::Bound)
    );
}

#[test]
fn decode_r_is_strict() {
    let (_, r, _) = aggregate(2);
    let bytes: Vec<u8> = r.iter().flat_map(|x| (*x as i32).to_le_bytes()).collect();
    assert_eq!(bytes.len(), R_BYTES);
    assert_eq!(decode_r(&bytes).unwrap(), r);
    assert_eq!(decode_r(&bytes[1..]), Err(LatticeError::Length));
    let mut long = bytes.clone();
    long.push(0);
    assert_eq!(decode_r(&long), Err(LatticeError::Length));
    assert_eq!(decode_r(&[]), Err(LatticeError::Length));
}

#[test]
fn profile_bytes_layout() {
    let p = profile_bytes();
    assert_eq!(p.len(), PROFILE_LEN);
    assert_eq!(p[0], PROFILE_ID);
    assert_eq!(p[1..3], 256u16.to_le_bytes());
    assert_eq!((p[3], p[4]), (5, 18));
    assert_eq!(p[5..7], (BOUND as u16).to_le_bytes());
    assert_eq!(p[7], 8);
    let cdt: Vec<u8> = CDT.iter().flatten().flat_map(|l| l.to_le_bytes()).collect();
    assert_eq!(cdt.len(), 254 * 24);
    assert_eq!(p[8..], h("lattice-cdt", &[&cdt]));
}
