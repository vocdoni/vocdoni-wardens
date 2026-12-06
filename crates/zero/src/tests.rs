//! Honest zero proofs, the protocol API, ZK, and a negative test per cheat; each `kill_*` test
//! turns off the group that rejects a cheat and shows the cheat then verifies. Run in release:
//! debug builds check constraints in the prover and panic first.

use std::panic::{AssertUnwindSafe, catch_unwind};

use ballot::shake_ref::{ShakePerm, commitment, mask_lane, rate_block};
use circuit::blind::{BLIND_RING, unmasked_terminal};
use circuit::stark::StarkError;
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use wardens_crypto::{CT_LEN, EncapsKey, Fp, KemDecapsKey, KemSeed, P, eval_poly};

use crate::Val;
use crate::air::*;
use crate::groups::with_disabled;
use crate::native::*;
use crate::proof::*;

const EID: [u8; 32] = [0xE7; 32];

/// A dealt package with its public side and witness.
struct Case {
    params: ZeroParams,
    dealer: u8,
    bytes: Vec<u8>,
    public: ZeroPublic,
    wit: ZeroWitness,
}

fn keys(nu: u8, rng: &mut StdRng) -> Vec<EncapsKey> {
    (0..nu)
        .map(|_| KemDecapsKey::from_seed(&KemSeed::generate(rng)).encaps_key())
        .collect()
}

fn case(nu: u8, theta: u8, lanes: u8, seed: u64) -> Case {
    let mut rng = StdRng::seed_from_u64(seed);
    let params = ZeroParams {
        eid: EID,
        nu,
        theta,
        lanes,
    };
    let dealer = 1 + (seed % u64::from(nu)) as u8;
    let eks = keys(nu, &mut rng);
    let (bytes, wit) = deal_zero(&params, dealer, &eks, &mut rng).unwrap();
    let public = ZeroPublic::from_package(&params, dealer, &bytes).unwrap();
    Case {
        params,
        dealer,
        bytes,
        public,
        wit,
    }
}

/// ν = 5, θ = 2, L = 2: degree 2.
fn small(seed: u64) -> Case {
    case(5, 2, 2, seed)
}

fn verify(c: &Case, proof: &[u8]) -> Result<(), ZeroError> {
    verify_zero(&c.params, c.dealer, &c.bytes, proof)
}

/// The witness coefficients with `a[l][0] = 0`, as the trace holds them.
fn coeffs(c: &Case) -> Vec<Vec<u64>> {
    (c.wit.coeffs.iter())
        .map(|x| core::iter::once(0).chain(x.iter().copied()).collect())
        .collect()
}

/// `f_l(i)` for every warden and lane.
fn shares_of(nu: u8, coeffs: &[Vec<u64>]) -> Vec<Vec<u64>> {
    (1..=nu)
        .map(|i| {
            (coeffs.iter())
                .map(|c| {
                    let c: Vec<Fp> = c.iter().map(|&x| Fp::from_u64_reduced(x)).collect();
                    eval_poly(&c, Fp::from(i)).value()
                })
                .collect()
        })
        .collect()
}

/// The attacker's public side: `e = shares + mask` and `h` of `sched`.
fn attacker_public(c: &Case, sched: &[ShakePerm], shares: &[Vec<u64>]) -> ZeroPublic {
    let lanes = usize::from(c.params.lanes);
    let mut p = c.public.clone();
    for (r, s) in sched.iter().enumerate() {
        p.h[r] = commitment(&s.output);
        for (l, &x) in shares[r].iter().enumerate().take(lanes) {
            let m = mask_lane(&s.output, l).unwrap();
            p.e[r * lanes + l] = (Fp::from_u64_reduced(x) + Fp::from_u64_reduced(m)).value();
        }
    }
    p
}

/// Proves `traces` against `public`, no native checks, and verifies against the same.
fn run_traces(
    c: &Case,
    public: &ZeroPublic,
    mut traces: Vec<RowMajorMatrix<Val>>,
) -> Result<(), ZeroError> {
    let st = Statement::new(&c.params, public)?;
    let pd = st.setup()?;
    let bytes = encode_proof(&st.prove(&pd, &mut traces)?)?;
    verify_public(&c.params, public, &bytes)
}

fn run(
    c: &Case,
    public: &ZeroPublic,
    sched: &[ShakePerm],
    coeffs: &[Vec<u64>],
) -> Result<(), ZeroError> {
    let traces = Statement::new(&c.params, public)?.traces(sched, coeffs);
    run_traces(c, public, traces)
}

/// Release: the verifier rejects with `want` in its error. Debug: the prover may panic first.
fn assert_rejected(f: impl FnOnce() -> Result<(), ZeroError>, want: &str) {
    match catch_unwind(AssertUnwindSafe(f)) {
        Err(_) if cfg!(debug_assertions) => {}
        Err(_) => panic!("prover panicked in a release build"),
        Ok(Err(ZeroError::Stark(StarkError::Verify(e)))) => {
            assert!(e.contains(want), "rejected for {e}")
        }
        Ok(other) => panic!("cheat not rejected: {other:?}"),
    }
}

const OOD: &str = "OodEvaluationMismatch";

fn stark_err(r: Result<(), ZeroError>) -> bool {
    matches!(r, Err(ZeroError::Stark(_)))
}

// --- honest proofs and the protocol API ---

#[test]
fn honest_proofs_verify() {
    for (nu, theta, lanes) in [
        (1, 1, 1),
        (4, 2, 1),
        (5, 2, 2),
        (7, 3, 2),
        (16, 6, 6),
        (16, 8, 2),
    ] {
        let c = case(nu, theta, lanes, u64::from(nu) * 100 + u64::from(theta));
        let proof = prove_zero(&c.params, c.dealer, &c.bytes, &c.wit).unwrap();
        assert_eq!(proof[0], ZERO_PROOF_VERSION);
        verify(&c, &proof).unwrap_or_else(|e| panic!("nu {nu} theta {theta} L {lanes}: {e}"));
    }
}

/// Every warden opens its share as a ballot share; the shares interpolate to 0 from any
/// 2θ − 1 wardens and lie on one polynomial of degree 2(θ − 1).
#[test]
fn package_opens_to_a_sharing_of_zero() {
    let c = case(7, 3, 2, 9);
    let lanes = usize::from(c.params.lanes);
    let sched = schedule(&c.public.ctx, &c.wit.keys);
    let mut shares = vec![vec![0u64; lanes]; 7];
    for (r, s) in sched.iter().enumerate() {
        assert_eq!(commitment(&s.output), c.public.h[r]);
        for (l, x) in shares[r].iter_mut().enumerate() {
            let e = Fp::from_u64_reduced(c.public.e[r * lanes + l]);
            *x = (e - Fp::from_u64_reduced(mask_lane(&s.output, l).unwrap())).value();
        }
    }
    let at0 = |xs: &[u8], l: usize| -> u64 {
        let mut acc = Fp::ZERO;
        for &xj in xs {
            let mut lj = Fp::ONE;
            for &xm in xs.iter().filter(|&&x| x != xj) {
                lj = lj * Fp::from(xm) * (Fp::from(xm) - Fp::from(xj)).inverse().unwrap();
            }
            acc += lj * Fp::from_u64_reduced(shares[usize::from(xj) - 1][l]);
        }
        acc.value()
    };
    for l in 0..lanes {
        assert_eq!(at0(&[1, 2, 3, 4, 5], l), 0);
        assert_eq!(at0(&[3, 4, 5, 6, 7], l), 0);
        assert_ne!(
            at0(&[1, 2, 3, 4], l),
            0,
            "4 shares do not fix a degree-4 polynomial"
        );
    }
}

/// The proof binds the whole package through its digest, and the dealer, eid and nonce
/// through ctx and the header.
#[test]
fn proof_binds_the_package() {
    let c = small(10);
    let proof = prove_zero(&c.params, c.dealer, &c.bytes, &c.wit).unwrap();
    verify(&c, &proof).unwrap();
    let e_end = HEADER_LEN + 8 * 5 * 2;
    let mut ct = c.bytes.clone();
    ct[e_end + 3 * CT_LEN + 100] ^= 1;
    let mut nonce = c.bytes.clone();
    nonce[70] ^= 1;
    let mut e = c.bytes.clone();
    e[HEADER_LEN + 8] ^= 1;
    let mut h = c.bytes.clone();
    let last = h.len() - 1;
    h[last] ^= 1;
    for (what, b) in [("ciphertext", ct), ("nonce", nonce), ("e", e), ("h", h)] {
        assert!(
            stark_err(verify_zero(&c.params, c.dealer, &b, &proof)),
            "{what}"
        );
    }
    let other = |p: ZeroParams, d: u8| verify_zero(&p, d, &c.bytes, &proof);
    let dealer = 1 + c.dealer % 5;
    assert!(matches!(
        other(c.params, dealer),
        Err(ZeroError::Native(NativeError::Package(_)))
    ));
    let eid = ZeroParams {
        eid: [0; 32],
        ..c.params
    };
    assert!(matches!(
        other(eid, c.dealer),
        Err(ZeroError::Native(NativeError::Package(_)))
    ));
    let theta = ZeroParams {
        theta: 3,
        ..c.params
    };
    assert!(other(theta, c.dealer).is_err(), "another degree bound");
}

/// A dealing of degree 4 proved under `θ = 3` is refused under the election's `θ = 2`, whose
/// wardens reconstruct from 3 sums; the package itself parses under either.
#[test]
fn neg_proof_for_a_higher_degree_bound() {
    let c = case(5, 3, 2, 12);
    let proof = prove_zero(&c.params, c.dealer, &c.bytes, &c.wit).unwrap();
    verify(&c, &proof).unwrap();
    let lower = ZeroParams {
        theta: 2,
        ..c.params
    };
    ZeroPublic::from_package(&lower, c.dealer, &c.bytes).unwrap();
    assert!(matches!(
        verify_zero(&lower, c.dealer, &c.bytes, &proof),
        Err(ZeroError::Stark(_))
    ));
}

#[test]
fn prover_checks_the_relation() {
    let c = small(11);
    let mut w = c.wit.clone();
    w.keys[2][0] ^= 1;
    assert!(matches!(
        prove_zero(&c.params, c.dealer, &c.bytes, &w),
        Err(ZeroError::Native(NativeError::H(3)))
    ));
    let mut w = c.wit.clone();
    w.coeffs[1][0] = (w.coeffs[1][0] + 1) % P;
    assert!(matches!(
        prove_zero(&c.params, c.dealer, &c.bytes, &w),
        Err(ZeroError::Native(NativeError::Share(1)))
    ));
    let mut w = c.wit.clone();
    w.coeffs[0].push(0);
    assert!(matches!(
        prove_zero(&c.params, c.dealer, &c.bytes, &w),
        Err(ZeroError::Native(NativeError::Shape))
    ));
}

/// `bytes` with the one-byte varint at `at` spelled in two bytes: postcard decodes it as before.
fn overlong(bytes: &[u8], at: usize) -> Vec<u8> {
    assert!(bytes[at] < 0x80, "a one-byte varint");
    let mut out = bytes[..at].to_vec();
    out.extend([bytes[at] | 0x80, 0x00]);
    out.extend_from_slice(&bytes[at + 1..]);
    out
}

/// One accepted byte string per proof: the last `degree_bits` (17 bytes before the end, ahead of
/// the two PoW witnesses) spelled overlong decodes the same and is refused.
#[test]
fn wire_is_canonical() {
    let c = small(13);
    let proof = prove_zero(&c.params, c.dealer, &c.bytes, &c.wit).unwrap();
    let at = proof.len() - 18;
    let long = overlong(&proof, at);
    let last = |b: &[u8]| {
        postcard::from_bytes::<p3_batch_stark::BatchProof<circuit::config::Config>>(&b[1..])
            .unwrap()
            .degree_bits
            .last()
            .copied()
    };
    assert_eq!(last(&long), last(&proof));
    assert!(matches!(
        verify(&c, &long),
        Err(ZeroError::Wire("non-canonical encoding"))
    ));
}

#[test]
fn wire_is_strict() {
    let c = small(12);
    let proof = prove_zero(&c.params, c.dealer, &c.bytes, &c.wit).unwrap();
    for v in [
        circuit::wire::PROOF_VERSION,
        0x53,
        0x54,
        0x5B,
        0x5C,
        0x5D,
        0x5E,
        0x63,
        0x64,
        0x85,
        0x86,
    ] {
        let mut other = proof.clone();
        other[0] = v;
        assert!(
            matches!(verify(&c, &other), Err(ZeroError::Wire(_))),
            "{v:#x}"
        );
    }
    let mut trailing = proof.clone();
    trailing.push(0);
    assert!(matches!(verify(&c, &trailing), Err(ZeroError::Wire(_))));
    assert!(matches!(verify(&c, &[]), Err(ZeroError::Wire("empty"))));
    let mut big = proof.clone();
    big.resize(MAX_ZERO_PROOF_BYTES + 1, 0);
    assert!(matches!(
        verify(&c, &big),
        Err(ZeroError::Wire("over the size cap"))
    ));
}

/// Truncations and byte flips of a valid proof are refused, and never by a panic.
#[test]
fn mutated_proofs_never_panic() {
    let c = small(13);
    let proof = prove_zero(&c.params, c.dealer, &c.bytes, &c.wit).unwrap();
    let refused = |bytes: &[u8], what: &str| match verify(&c, bytes) {
        Ok(()) => panic!("{what}: accepted"),
        Err(ZeroError::Panic) => panic!("{what}: panicked"),
        Err(_) => {}
    };
    let n = proof.len();
    for cut in [0, 1, 2, 40, n / 2, n - 8, n - 1] {
        refused(&proof[..cut], &format!("cut at {cut}"));
    }
    let mut rng = StdRng::seed_from_u64(0x5eed);
    for i in 0..200 {
        let mut bytes = proof.clone();
        let pos = rng.random_range(0..n);
        bytes[pos] ^= rng.random_range(1..=255u8);
        refused(&bytes, &format!("flip {i} at {pos}"));
    }
}

#[test]
fn two_proofs_differ() {
    let c = small(14);
    let a = prove_zero(&c.params, c.dealer, &c.bytes, &c.wit).unwrap();
    let b = prove_zero(&c.params, c.dealer, &c.bytes, &c.wit).unwrap();
    assert_ne!(a, b);
    verify(&c, &a).unwrap();
    verify(&c, &b).unwrap();
}

/// Each table's published LogUp terminal differs from the one its own tuples give; with the
/// ring off they are equal.
#[test]
fn terminals_are_masked() {
    let c = small(15);
    let proved = || {
        let st = Statement::new(&c.params, &c.public).unwrap();
        let pd = st.setup().unwrap();
        let mut traces = st.traces(&schedule(&c.public.ctx, &c.wit.keys), &coeffs(&c));
        let proof = st.prove(&pd, &mut traces).unwrap();
        (0..2)
            .map(|i| {
                let published = proof.lookup_terminals[i].as_ref().map(|t| t.0);
                let own = unmasked_terminal(&st.tables, i, &traces, &st.pvs, &proof, &pd.common);
                assert!(own.is_some() && published.is_some(), "table {i}");
                (published, own)
            })
            .collect::<Vec<_>>()
    };
    for (i, (published, own)) in proved().into_iter().enumerate() {
        assert_ne!(published, own, "table {i} is not masked");
    }
    for (i, (published, own)) in with_disabled(&[BLIND_RING], proved).into_iter().enumerate() {
        assert_eq!(published, own, "table {i} without the ring");
    }
}

/// Every shape up to ν = 16, L = 6 and the largest degree keeps 100 conjectured bits.
#[test]
fn zero_proof_keeps_100_bits() {
    for (nu, theta, lanes) in [(5, 2, 2), (16, 6, 2), (16, 8, 6)] {
        let c = case(nu, theta, lanes, 1);
        let st = Statement::new(&c.params, &c.public).unwrap();
        let b = st.bits();
        eprintln!(
            "{} zero nu={nu} theta={theta} L={lanes} heights {:?}: {b}",
            circuit::config::PROFILE,
            st.heights
        );
        assert!(b.conjectured >= 100.0, "{b}");
    }
}

// --- cheats, one per group ---

/// Shares of `Z_0 + 5` in lane 0: the trace holds `a[0][0] = 5`, `e` follows.
fn nonzero_constant() -> (Case, ZeroPublic, Vec<ShakePerm>, Vec<Vec<u64>>) {
    let c = small(20);
    let mut a = coeffs(&c);
    a[0][0] = 5;
    let sched = schedule(&c.public.ctx, &c.wit.keys);
    let p = attacker_public(&c, &sched, &shares_of(5, &a));
    (c, p, sched, a)
}

#[test]
fn neg_zero_const_nonzero_constant() {
    let (c, p, sched, a) = nonzero_constant();
    let w = ZeroWitness {
        coeffs: c.wit.coeffs.clone(),
        keys: c.wit.keys.clone(),
    };
    assert!(matches!(
        check_zero(&c.params, &p, &w),
        Err(NativeError::Share(1))
    ));
    assert_rejected(|| run(&c, &p, &sched, &a), OOD);
}

#[test]
fn kill_zero_const_nonzero_constant_verifies() {
    let (c, p, sched, a) = nonzero_constant();
    with_disabled(&[ZERO_CONST], || run(&c, &p, &sched, &a)).unwrap();
}

/// Shares of a degree-3 polynomial (bound 2) with constant 0; the trace can hold only three
/// coefficients, so it takes the first three.
fn degree_too_high() -> (Case, ZeroPublic, Vec<ShakePerm>, Vec<Vec<u64>>) {
    let c = small(21);
    let mut full = coeffs(&c);
    full[1].push(12345);
    let sched = schedule(&c.public.ctx, &c.wit.keys);
    let p = attacker_public(&c, &sched, &shares_of(5, &full));
    let w = ZeroWitness {
        coeffs: c.wit.coeffs.clone(),
        keys: c.wit.keys.clone(),
    };
    assert!(matches!(
        check_zero(&c.params, &p, &w),
        Err(NativeError::Share(1))
    ));
    (c, p, sched, coeffs(&small(21)))
}

#[test]
fn neg_zero_mask_degree_too_high() {
    let (c, p, sched, a) = degree_too_high();
    assert_rejected(|| run(&c, &p, &sched, &a), OOD);
}

#[test]
fn kill_zero_mask_degree_too_high_verifies() {
    let (c, p, sched, a) = degree_too_high();
    with_disabled(&[ZERO_MASK], || run(&c, &p, &sched, &a)).unwrap();
}

/// Warden 3's `e` masked under another key; its `h` and the trace keep the real one.
fn wrong_mask() -> (Case, ZeroPublic, Vec<ShakePerm>, Vec<Vec<u64>>) {
    let c = small(22);
    let sched = schedule(&c.public.ctx, &c.wit.keys);
    let other = ShakePerm::of_block(3, &rate_block(3, &[0x42; 32], &c.public.ctx));
    let mut p = c.public.clone();
    let share = shares_of(5, &coeffs(&c));
    for (l, &x) in share[2].iter().enumerate() {
        let m = mask_lane(&other.output, l).unwrap();
        p.e[2 * 2 + l] = (Fp::from_u64_reduced(x) + Fp::from_u64_reduced(m)).value();
    }
    let a = coeffs(&c);
    (c, p, sched, a)
}

#[test]
fn neg_zero_mask_wrong_mask() {
    let (c, p, sched, a) = wrong_mask();
    assert_rejected(|| run(&c, &p, &sched, &a), OOD);
}

#[test]
fn kill_zero_mask_wrong_mask_verifies() {
    let (c, p, sched, a) = wrong_mask();
    with_disabled(&[ZERO_MASK], || run(&c, &p, &sched, &a)).unwrap();
}

/// Warden 4's `h` from another key; `e` and the trace keep the real one.
fn wrong_h() -> (Case, ZeroPublic, Vec<ShakePerm>, Vec<Vec<u64>>) {
    let c = small(23);
    let sched = schedule(&c.public.ctx, &c.wit.keys);
    let other = ShakePerm::of_block(4, &rate_block(4, &[0x43; 32], &c.public.ctx));
    let mut p = c.public.clone();
    p.h[3] = commitment(&other.output);
    let a = coeffs(&c);
    (c, p, sched, a)
}

#[test]
fn neg_zero_h_wrong_h() {
    let (c, p, sched, a) = wrong_h();
    assert_rejected(|| run(&c, &p, &sched, &a), OOD);
}

#[test]
fn kill_zero_h_wrong_h_verifies() {
    let (c, p, sched, a) = wrong_h();
    with_disabled(&[ZERO_H], || run(&c, &p, &sched, &a)).unwrap();
}

/// Warden 2's row holds another zero polynomial in lane 1, its `e` following that one: every row
/// is a sharing of 0, but not one sharing.
fn two_polynomials() -> (Case, ZeroPublic, Vec<RowMajorMatrix<Val>>) {
    let c = small(24);
    let a = coeffs(&c);
    let mut b = a.clone();
    b[1][1] = (b[1][1] + 1) % P;
    let sched = schedule(&c.public.ctx, &c.wit.keys);
    let mut shares = shares_of(5, &a);
    shares[1] = shares_of(5, &b)[1].clone();
    let p = attacker_public(&c, &sched, &shares);
    let st = Statement::new(&c.params, &p).unwrap();
    let mut traces = st.traces(&sched, &a);
    let l = st.zero().layout();
    let w = traces[0].width;
    traces[0].values[w + l.a(1, 1)] = Val::from_u64(b[1][1]);
    (c, p, traces)
}

#[test]
fn neg_zero_carry_two_polynomials() {
    let (c, p, traces) = two_polynomials();
    assert_rejected(|| run_traces(&c, &p, traces), OOD);
}

#[test]
fn kill_zero_carry_two_polynomials_verifies() {
    let (c, p, traces) = two_polynomials();
    with_disabled(&[ZERO_CARRY], || run_traces(&c, &p, traces)).unwrap();
}

/// Warden 5's row absorbs another package's ctx; `e` and `h` follow that stream.
fn other_ctx() -> (Case, ZeroPublic, Vec<ShakePerm>, Vec<Vec<u64>>) {
    let c = small(25);
    let mut sched = schedule(&c.public.ctx, &c.wit.keys);
    sched[4] = ShakePerm::of_block(5, &rate_block(5, &c.wit.keys[4], &[0x77; 32]));
    let a = coeffs(&c);
    let p = attacker_public(&c, &sched, &shares_of(5, &a));
    (c, p, sched, a)
}

#[test]
fn neg_zero_blk_other_ctx() {
    let (c, p, sched, a) = other_ctx();
    assert_rejected(|| run(&c, &p, &sched, &a), OOD);
}

#[test]
fn kill_zero_blk_other_ctx_verifies() {
    let (c, p, sched, a) = other_ctx();
    with_disabled(&[ZERO_BLK], || run(&c, &p, &sched, &a)).unwrap();
}

#[test]
fn neg_zero_recv_output_limb_forged() {
    let c = small(26);
    let st = Statement::new(&c.params, &c.public).unwrap();
    let mut traces = st.traces(&schedule(&c.public.ctx, &c.wit.keys), &coeffs(&c));
    let l = st.zero().layout();
    // Capacity output lane 20 of warden 2's row: no other constraint reads it.
    let w = traces[0].width;
    traces[0].values[w + l.out + 4 * 20] += Val::ONE;
    assert_rejected(|| run_traces(&c, &c.public, traces), "Lookup");
}
