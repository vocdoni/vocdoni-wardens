//! Native ML-KEM-768 (FIPS 203) for the complaint statement: the public key and ciphertext as the
//! verifier reads them, the warden's `(s, e)` re-derived from its seed, K-PKE encrypt and decrypt
//! and the lattice seed of a key. Products are schoolbook in the coefficient domain, so the
//! cross-checks against ml-kem test an independent implementation.

use sha3::{Digest, Sha3_256, Sha3_512};
use shake::{ExtendableOutput, Shake128, Shake256, Update, XofReader};
use subtle::{ConditionallySelectable, ConstantTimeEq};
use wardens_crypto::{CT_LEN, EK_LEN, EncapsKey, KemSeed};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const N: usize = 256;
pub const K: usize = 3;
pub const Q: i64 = 3329;
pub const ETA: i64 = 2;
/// SHAKE kind byte of the lattice seed.
pub const KIND_SEED: u8 = 0x06;
const _: () = assert!(KIND_SEED == wardens_crypto::SHAKE_KIND_SEED);
pub const DU: u32 = 10;
pub const DV: u32 = 4;
/// `Decompress_1(1)`, the value a message bit 1 adds to `v`.
pub const HALF_Q: i64 = 1665;
const POLY12: usize = 384;
pub const C1_LEN: usize = K * 32 * DU as usize;
pub const PRF_LEN: usize = 64 * ETA as usize;
/// PRF calls of K-PKE.Encrypt: `r` (N = 0..2), `e1` (3..5), `e2` (6).
pub const PRF_CALLS: usize = 2 * K + 1;
/// PRF calls of K-PKE.KeyGen: `s` (N = 0..2), `e` (3..5).
pub const KEY_PRFS: usize = 2 * K;
/// CBD noise slots of the statement: Encrypt's seven, then KeyGen's six.
pub const SLOTS: usize = PRF_CALLS + KEY_PRFS;
const _: () = assert!(C1_LEN + 32 * DV as usize == CT_LEN && 32 + K * POLY12 == EK_LEN);

pub type Poly = [i64; N];

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NativeError {
    #[error("encapsulation key fails the FIPS 203 checks")]
    Ek,
    #[error("ciphertext is not {CT_LEN} bytes")]
    Ct,
    #[error("the seed's encapsulation key is not the given one")]
    KeyMismatch,
}

/// `Compress_d(x) = round(2^d·x / q) mod 2^d` for `x ∈ [0, q)`; ties cannot occur as `q` is odd.
pub fn compress(d: u32, x: i64) -> i64 {
    (((x << d) + Q / 2) / Q) & ((1 << d) - 1)
}

/// `Decompress_d(y) = round(q·y / 2^d)`.
pub fn decompress(d: u32, y: i64) -> i64 {
    (Q * y + (1 << (d - 1))) >> d
}

/// `x mod q` in `[0, q)` without a branch on the sign of `x` (`rem_euclid` has one).
pub fn modq(x: i64) -> i64 {
    let r = x % Q;
    r + (Q & (r >> 63))
}

/// ByteDecode_d of `32·d` bytes, without the reduction mod `q` (callers check `d = 12` values).
pub fn byte_decode(d: u32, bytes: &[u8]) -> Poly {
    let d = d as usize;
    let mut f = [0i64; N];
    for (i, c) in f.iter_mut().enumerate() {
        for j in 0..d {
            let bit = i * d + j;
            *c |= i64::from((bytes[bit / 8] >> (bit % 8)) & 1) << j;
        }
    }
    f
}

/// ByteEncode_d into `32·d` bytes of the low `d` bits of every coefficient.
pub fn byte_encode(d: u32, f: &Poly, out: &mut [u8]) {
    let d = d as usize;
    out.fill(0);
    for (i, &c) in f.iter().enumerate() {
        for j in 0..d {
            let bit = i * d + j;
            out[bit / 8] |= (((c >> j) & 1) as u8) << (bit % 8);
        }
    }
}

/// `17^BitRev7(i) mod q`, FIPS 203 §4.3.
fn zeta(i: usize) -> i64 {
    let e = (i as u8).reverse_bits() >> 1;
    (0..e).fold(1, |acc, _| acc * 17 % Q)
}

/// FIPS 203 Algorithm 9 on coefficients in `[0, q)`.
pub fn ntt(f: &mut Poly) {
    let (mut i, mut len) = (1, 128);
    while len >= 2 {
        for start in (0..N).step_by(2 * len) {
            let z = zeta(i);
            i += 1;
            for j in start..start + len {
                let t = z * f[j + len] % Q;
                f[j + len] = modq(f[j] - t);
                f[j] = (f[j] + t) % Q;
            }
        }
        len /= 2;
    }
}

/// FIPS 203 Algorithm 10 on values in `[0, q)`.
pub fn intt(f: &mut Poly) {
    let (mut i, mut len) = (127, 2);
    while len <= 128 {
        for start in (0..N).step_by(2 * len) {
            let z = zeta(i);
            i -= 1;
            for j in start..start + len {
                let t = f[j];
                f[j] = (t + f[j + len]) % Q;
                f[j + len] = modq(z * (f[j + len] - t));
            }
        }
        len *= 2;
    }
    for c in f.iter_mut() {
        *c = *c * 3303 % Q;
    }
}

/// `acc += a·b` in `Z[X]/(X^256 + 1)`, exact over the integers. Skips zero coefficients of `a`,
/// so callers pass the public operand as `a` and the secret one as `b`.
pub fn mul_add(acc: &mut Poly, a: &Poly, b: &Poly) {
    for (x, &ax) in a.iter().enumerate() {
        if ax == 0 {
            continue;
        }
        for (y, &by) in b.iter().enumerate() {
            if x + y < N {
                acc[x + y] += ax * by;
            } else {
                acc[x + y - N] -= ax * by;
            }
        }
    }
}

/// FIPS 203 Algorithm 7, `SampleNTT(ρ || j || i)` with SHAKE128.
pub fn sample_ntt(rho: &[u8; 32], j: u8, i: u8) -> Poly {
    let mut xof = Shake128::default();
    xof.update(rho);
    xof.update(&[j, i]);
    let mut r = xof.finalize_xof();
    let mut a = [0i64; N];
    let mut n = 0;
    while n < N {
        let mut c = [0u8; 3];
        r.read(&mut c);
        let d1 = i64::from(c[0]) + 256 * i64::from(c[1] & 15);
        let d2 = i64::from(c[1] >> 4) + 16 * i64::from(c[2]);
        for d in [d1, d2] {
            if d < Q && n < N {
                a[n] = d;
                n += 1;
            }
        }
    }
    a
}

/// FIPS 203 Algorithm 8 with `η = 2`: coefficient `i` is `b[4i] + b[4i+1] − b[4i+2] − b[4i+3]`.
pub fn cbd2(bytes: &[u8; PRF_LEN]) -> Poly {
    let bit = |k: usize| i64::from((bytes[k / 8] >> (k % 8)) & 1);
    core::array::from_fn(|i| bit(4 * i) + bit(4 * i + 1) - bit(4 * i + 2) - bit(4 * i + 3))
}

/// `PRF_2(r, n) = SHAKE256(r || n, 128)`.
pub fn prf(r: &[u8; 32], n: u8) -> [u8; PRF_LEN] {
    let mut out = [0u8; PRF_LEN];
    shake256(&[r, &[n]], &mut out);
    out
}

pub fn shake256(parts: &[&[u8]], out: &mut [u8]) {
    let mut x = Shake256::default();
    for p in parts {
        x.update(p);
    }
    x.finalize_xof().read(out);
}

/// `G(m || H(ek)) = (K', r')`, SHA3-512.
pub fn g(m: &[u8; 32], h_ek: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut d = Sha3_512::new()
        .chain_update(m)
        .chain_update(h_ek)
        .finalize();
    let (mut k, mut r) = ([0u8; 32], [0u8; 32]);
    k.copy_from_slice(&d[..32]);
    r.copy_from_slice(&d[32..]);
    d.as_mut_slice().zeroize();
    (k, r)
}

/// `J(z || c) = SHAKE256(z || c, 32)`, the implicit-rejection key (not in the relation).
pub fn j(z: &[u8; 32], ct: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    shake256(&[z, ct], &mut out);
    out
}

/// The encapsulation key as the verifier uses it: `A = INTT(Â)` and `t = INTT(t̂)` in coefficient
/// form in `[0, q)`, and `H(ek)`.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    pub ek: Vec<u8>,
    pub rho: [u8; 32],
    /// `A[i][j] = INTT(SampleNTT(ρ || j || i))`.
    pub a: Box<[[Poly; K]; K]>,
    pub t: Box<[Poly; K]>,
    pub h_ek: [u8; 32],
}

impl PublicKey {
    /// Refuses a key that fails the FIPS 203 §7.2 checks (length, coefficients below `q`).
    pub fn from_bytes(ek: &[u8]) -> Result<Self, NativeError> {
        EncapsKey::from_bytes(ek).map_err(|_| NativeError::Ek)?;
        let mut rho = [0u8; 32];
        rho.copy_from_slice(&ek[K * POLY12..]);
        let mut a = Box::new([[[0i64; N]; K]; K]);
        for (i, row) in a.iter_mut().enumerate() {
            for (j, p) in row.iter_mut().enumerate() {
                *p = sample_ntt(&rho, j as u8, i as u8);
                intt(p);
            }
        }
        let mut t = Box::new([[0i64; N]; K]);
        for (i, p) in t.iter_mut().enumerate() {
            *p = byte_decode(12, &ek[i * POLY12..(i + 1) * POLY12]);
            intt(p);
        }
        let mut h_ek = [0u8; 32];
        h_ek.copy_from_slice(&Sha3_256::digest(ek));
        Ok(Self {
            ek: ek.to_vec(),
            rho,
            a,
            t,
            h_ek,
        })
    }
}

impl core::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PublicKey(H(ek) {:02x?})", &self.h_ek[..8])
    }
}

/// A ciphertext: its bytes, `ByteDecode_10(c1)`, `ByteDecode_4(c2)` and their decompressions.
#[derive(Clone, PartialEq, Eq)]
pub struct Ciphertext {
    pub bytes: Vec<u8>,
    pub c1: Box<[Poly; K]>,
    pub c2: Poly,
    pub u: Box<[Poly; K]>,
    pub v: Poly,
}

impl Ciphertext {
    /// Every `CT_LEN`-byte string is a ciphertext (FIPS 203 §7.3 checks only the length).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, NativeError> {
        if bytes.len() != CT_LEN {
            return Err(NativeError::Ct);
        }
        let poly_len = 32 * DU as usize;
        let c1: Box<[Poly; K]> = Box::new(core::array::from_fn(|i| {
            byte_decode(DU, &bytes[i * poly_len..(i + 1) * poly_len])
        }));
        let c2 = byte_decode(DV, &bytes[C1_LEN..]);
        let u = Box::new(c1.map(|p| p.map(|y| decompress(DU, y))));
        let v = c2.map(|y| decompress(DV, y));
        Ok(Self {
            bytes: bytes.to_vec(),
            c1,
            c2,
            u,
            v,
        })
    }
}

impl core::fmt::Debug for Ciphertext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Ciphertext({} bytes)", self.bytes.len())
    }
}

/// The warden's KeyGen seed `d`, its rejection secret `z` and the `s`, `e` that `d` gives.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey {
    pub d: [u8; 32],
    pub z: [u8; 32],
    pub s: Box<[Poly; K]>,
    pub e: Box<[Poly; K]>,
}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretKey(<redacted>)")
    }
}

/// `ByteEncode_12(NTT(A·s + e mod q)) || ρ`, the encapsulation key of `(s, e)` under `ρ`.
pub fn ek_from(rho: &[u8; 32], a: &[[Poly; K]; K], s: &[Poly; K], e: &[Poly; K]) -> Vec<u8> {
    let mut ek = vec![0u8; EK_LEN];
    for i in 0..K {
        let mut t = Zeroizing::new(e[i]);
        for (aij, sj) in a[i].iter().zip(s.iter()) {
            mul_add(&mut t, aij, sj);
        }
        for c in t.iter_mut() {
            *c = modq(*c);
        }
        ntt(&mut t);
        byte_encode(12, &t, &mut ek[i * POLY12..(i + 1) * POLY12]);
    }
    ek[K * POLY12..].copy_from_slice(rho);
    ek
}

/// `(ρ, σ) = G(d || k)` (FIPS 203 Algorithm 13, line 1).
pub fn g_keygen(d: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut out = Sha3_512::new()
        .chain_update(d)
        .chain_update([K as u8])
        .finalize();
    let (mut rho, mut sigma) = ([0u8; 32], [0u8; 32]);
    rho.copy_from_slice(&out[..32]);
    sigma.copy_from_slice(&out[32..]);
    out.as_mut_slice().zeroize();
    (rho, sigma)
}

impl SecretKey {
    /// K-PKE.KeyGen from `d` (FIPS 203 Algorithm 13): `s = CBD(PRF(σ, 0..2))`,
    /// `e = CBD(PRF(σ, 3..5))`. Not checked against any key.
    pub fn from_d(d: &[u8; 32], z: &[u8; 32]) -> (Self, [u8; 32]) {
        let (rho, sigma) = g_keygen(d);
        let sigma = Zeroizing::new(sigma);
        let sk = Self {
            d: *d,
            z: *z,
            s: Box::new(core::array::from_fn(|n| cbd2(&prf(&sigma, n as u8)))),
            e: Box::new(core::array::from_fn(|n| cbd2(&prf(&sigma, (K + n) as u8)))),
        };
        (sk, rho)
    }

    /// From the warden's seed, split `(d, z)` as ml-kem's `from_seed`; refuses a seed whose
    /// re-encoded key is not `pk`, so `s` and `e` are exactly ml-kem's.
    pub fn from_seed(seed: &KemSeed, pk: &PublicKey) -> Result<Self, NativeError> {
        let mut d = Zeroizing::new([0u8; 32]);
        let mut z = Zeroizing::new([0u8; 32]);
        d.copy_from_slice(&seed.as_bytes()[..32]);
        z.copy_from_slice(&seed.as_bytes()[32..]);
        let (sk, rho) = Self::from_d(&d, &z);
        if rho != pk.rho || ek_from(&pk.rho, &pk.a, &sk.s, &sk.e) != pk.ek {
            return Err(NativeError::KeyMismatch);
        }
        Ok(sk)
    }
}

/// `w = v' − sᵀ·u'` over the integers (not reduced).
pub fn decrypt_w(sk: &SecretKey, ct: &Ciphertext) -> Poly {
    let mut su = [0i64; N];
    for (sj, uj) in sk.s.iter().zip(ct.u.iter()) {
        mul_add(&mut su, uj, sj);
    }
    core::array::from_fn(|m| ct.v[m] - su[m])
}

/// K-PKE.Decrypt (FIPS 203 Algorithm 15): `ByteEncode_1(Compress_1(v' − sᵀ·u'))`.
pub fn decrypt(sk: &SecretKey, ct: &Ciphertext) -> [u8; 32] {
    let w = Zeroizing::new(decrypt_w(sk, ct));
    let bits = Zeroizing::new(w.map(|x| compress(1, modq(x))));
    let mut m = [0u8; 32];
    byte_encode(1, &bits, &mut m);
    m
}

/// The noise of K-PKE.Encrypt from `r'`: `r_0..2`, `e1_0..2`, `e2` (FIPS 203 Algorithm 14).
pub fn encrypt_noise(r: &[u8; 32]) -> Zeroizing<[Poly; PRF_CALLS]> {
    Zeroizing::new(core::array::from_fn(|n| cbd2(&prf(r, n as u8))))
}

/// `u = Aᵀ·r + e1` and `v = tᵀ·r + e2 + Decompress_1(m)`, reduced to `[0, q)`.
pub fn encrypt_uv(pk: &PublicKey, m: &[u8; 32], r: &[u8; 32]) -> (Box<[Poly; K]>, Poly) {
    let noise = encrypt_noise(r);
    let mut u = Box::new([[0i64; N]; K]);
    for (i, ui) in u.iter_mut().enumerate() {
        for j in 0..K {
            mul_add(ui, &pk.a[j][i], &noise[j]);
        }
        for (c, e) in ui.iter_mut().zip(&noise[K + i]) {
            *c = modq(*c + e);
        }
    }
    let mu = byte_decode(1, m);
    let mut v = [0i64; N];
    for (tj, rj) in pk.t.iter().zip(noise.iter()) {
        mul_add(&mut v, tj, rj);
    }
    for ((c, e), b) in v.iter_mut().zip(&noise[2 * K]).zip(&mu) {
        *c = modq(*c + e + HALF_Q * b);
    }
    (u, v)
}

/// K-PKE.Encrypt (FIPS 203 Algorithm 14).
pub fn encrypt(pk: &PublicKey, m: &[u8; 32], r: &[u8; 32]) -> Vec<u8> {
    let (mut u, v) = encrypt_uv(pk, m, r);
    let v = Zeroizing::new(v);
    let mut out = vec![0u8; CT_LEN];
    let poly_len = 32 * DU as usize;
    for (i, ui) in u.iter().enumerate() {
        let c = ui.map(|x| compress(DU, x));
        byte_encode(DU, &c, &mut out[i * poly_len..(i + 1) * poly_len]);
    }
    byte_encode(DV, &v.map(|x| compress(DV, x)), &mut out[C1_LEN..]);
    u.zeroize();
    out
}

/// ML-KEM.Decaps_internal (FIPS 203 Algorithm 18). Both keys are always computed and the
/// choice is a constant-time select on the constant-time comparison of `c'` with `ct`.
pub fn decaps(pk: &PublicKey, sk: &SecretKey, ct: &Ciphertext) -> [u8; 32] {
    let m = Zeroizing::new(decrypt(sk, ct));
    let (kp, r) = g(&m, &pk.h_ek);
    let (kp, r) = (Zeroizing::new(kp), Zeroizing::new(r));
    let kbar = Zeroizing::new(j(&sk.z, &ct.bytes));
    let c = Zeroizing::new(encrypt(pk, &m, &r));
    let same = c.as_slice().ct_eq(ct.bytes.as_slice());
    core::array::from_fn(|i| u8::conditional_select(&kbar[i], &kp[i], same))
}

/// The seed `SHAKE256(76 02 06 i || key || ctx)[0..32]` of warden `i`'s lattice opening, computed
/// here independently of `wardens_crypto::lattice_seed`.
pub fn stream_seed(key: &[u8; 32], ctx: &[u8; 32], index: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    shake256(&[&[0x76, 0x02, KIND_SEED, index], key, ctx], &mut out);
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use ml_kem::kem::{Decapsulate, KeyExport};
    use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem768};
    use rand::rngs::StdRng;
    use rand::{Rng, RngExt, SeedableRng};

    use super::*;

    pub(crate) fn keypair(seed: u8) -> (KemSeed, PublicKey) {
        let seed = KemSeed::from_bytes(&[seed; 64]);
        let ek = wardens_crypto::KemDecapsKey::from_seed(&seed)
            .encaps_key()
            .to_bytes();
        (seed, PublicKey::from_bytes(&ek).unwrap())
    }

    fn ml_dk(seed: &KemSeed) -> DecapsulationKey<MlKem768> {
        DecapsulationKey::<MlKem768>::from_seed(ml_kem::Seed::from(*seed.as_bytes()))
    }

    pub(crate) fn encaps(pk: &PublicKey, m: &[u8; 32]) -> (Vec<u8>, [u8; 32]) {
        let ek = EncapsulationKey::<MlKem768>::new(&pk.ek.as_slice().try_into().unwrap()).unwrap();
        let (ct, key) = ek.encapsulate_deterministic(&(*m).into());
        let mut k = [0u8; 32];
        k.copy_from_slice(key.as_slice());
        (ct.to_vec(), k)
    }

    /// The exact integer formula is `round(2^d·x / q) mod 2^d` with rationals, for every residue.
    #[test]
    fn compress_and_decompress_are_the_fips_roundings() {
        for d in [1u32, 4, 10] {
            for x in 0..Q {
                // round(a/b) = floor((2a + b) / 2b), exact for odd b.
                let want = (((x << (d + 1)) + Q) / (2 * Q)) % (1 << d);
                assert_eq!(compress(d, x), want, "d {d} x {x}");
            }
            for y in 0..(1i64 << d) {
                let want = (2 * Q * y + (1 << d)) / (1 << (d + 1));
                assert_eq!(decompress(d, y), want);
            }
        }
        // Compress_1 is 1 exactly on [833, 2496]; the Decompress ties round half up.
        assert!((0..Q).all(|x| (compress(1, x) == 1) == (833..=2496).contains(&x)));
        assert_eq!(
            [decompress(10, 512), decompress(4, 8), decompress(1, 1)],
            [1665; 3]
        );
    }

    #[test]
    fn ntt_round_trips_and_matches_fips_zetas() {
        // FIPS 203 Appendix A: the first five and the last.
        assert_eq!(
            (0..5).map(zeta).collect::<Vec<_>>(),
            [1, 1729, 2580, 3289, 2642]
        );
        assert_eq!(zeta(127), 2154);
        let mut rng = StdRng::seed_from_u64(1);
        let f: Poly = core::array::from_fn(|_| rng.random_range(0..Q));
        let mut g = f;
        ntt(&mut g);
        intt(&mut g);
        assert_eq!(f, g);
    }

    /// KeyGen from `d = seed[0..32]` re-encodes ml-kem's key byte for byte, so `s`, `e`, ExpandA,
    /// the NTT and ByteEncode_12 agree with ml-kem, and `z = seed[32..64]` is ml-kem's (pinned
    /// by the invalid-ciphertext Decaps differential).
    #[test]
    fn seed_gives_ml_kem_s_and_e() {
        let (seed, pk) = keypair(3);
        let sk = SecretKey::from_seed(&seed, &pk).unwrap();
        assert!(sk.s.iter().flatten().any(|&c| c.abs() == 2));
        assert!(
            sk.s.iter()
                .chain(sk.e.iter())
                .flatten()
                .all(|c| c.abs() <= ETA)
        );
        assert_eq!(&sk.d[..], &seed.as_bytes()[..32]);
        assert_eq!(g_keygen(&sk.d).0, pk.rho);
        let (_, other) = keypair(4);
        assert_eq!(
            SecretKey::from_seed(&seed, &other).err(),
            Some(NativeError::KeyMismatch)
        );
        let mut bad = pk.ek.clone();
        bad[..2].copy_from_slice(&[0xFF, 0xFF]);
        assert_eq!(PublicKey::from_bytes(&bad).err(), Some(NativeError::Ek));
        assert_eq!(
            Ciphertext::from_bytes(&[0; CT_LEN - 1]).err(),
            Some(NativeError::Ct)
        );
    }

    #[test]
    fn modq_matches_rem_euclid() {
        for x in [-(1i64 << 40), -3330, -3329, -1, 0, 1, 3328, 3329, 1 << 40] {
            assert_eq!(modq(x), x.rem_euclid(Q), "{x}");
        }
    }

    /// Native encrypt, decrypt and `G` against ml-kem's deterministic encapsulation.
    #[test]
    fn encrypt_and_decrypt_match_ml_kem() {
        let (seed, pk) = keypair(5);
        let sk = SecretKey::from_seed(&seed, &pk).unwrap();
        let mut rng = StdRng::seed_from_u64(9);
        for _ in 0..16 {
            let mut m = [0u8; 32];
            rng.fill_bytes(&mut m);
            let (ct, key) = encaps(&pk, &m);
            let ct = Ciphertext::from_bytes(&ct).unwrap();
            assert_eq!(decrypt(&sk, &ct), m);
            let (kp, r) = g(&m, &pk.h_ek);
            assert_eq!(kp, key);
            assert_eq!(encrypt(&pk, &m, &r), ct.bytes);
        }
    }

    /// The Decaps differential ciphertexts: native Decaps, with `z = seed[32..64]`,
    /// equals ml-kem's on each, valid or not.
    pub(crate) fn differential_ciphertexts(
        pk: &PublicKey,
        other: &PublicKey,
    ) -> Vec<(&'static str, Vec<u8>)> {
        let mut rng = StdRng::seed_from_u64(77);
        let mut m = [0u8; 32];
        rng.fill_bytes(&mut m);
        let valid = encaps(pk, &m).0;
        let mut flip_c1 = valid.clone();
        flip_c1[17] ^= 0x04;
        let mut flip_c2 = valid.clone();
        flip_c2[C1_LEN + 5] ^= 0x10;
        // Every c1 coefficient 512 and every c2 coefficient 8: the Decompress ties.
        let mut ties = vec![0u8; CT_LEN];
        let poly_len = 32 * DU as usize;
        for i in 0..K {
            byte_encode(DU, &[512; N], &mut ties[i * poly_len..(i + 1) * poly_len]);
        }
        byte_encode(DV, &[8; N], &mut ties[C1_LEN..]);
        let mut junk = vec![0u8; CT_LEN];
        rng.fill_bytes(&mut junk);
        vec![
            ("valid", valid),
            ("bit flipped in c1", flip_c1),
            ("bit flipped in c2", flip_c2),
            ("all zero", vec![0; CT_LEN]),
            ("all 0xFF", vec![0xFF; CT_LEN]),
            ("decompress ties", ties),
            ("valid for another key", encaps(other, &m).0),
            ("random", junk),
        ]
    }

    #[test]
    fn decaps_matches_ml_kem_on_valid_and_invalid_ciphertexts() {
        let (seed, pk) = keypair(6);
        let (_, other) = keypair(7);
        let sk = SecretKey::from_seed(&seed, &pk).unwrap();
        let dk = ml_dk(&seed);
        assert_eq!(dk.encapsulation_key().to_bytes().as_slice(), &pk.ek[..]);
        for (what, ct) in differential_ciphertexts(&pk, &other) {
            let want = dk.decapsulate(&ct.as_slice().try_into().unwrap());
            let c = Ciphertext::from_bytes(&ct).unwrap();
            assert_eq!(&decaps(&pk, &sk, &c)[..], want.as_slice(), "{what}");
            let m = decrypt(&sk, &c);
            let (kp, r) = g(&m, &pk.h_ek);
            let valid = encrypt(&pk, &m, &r) == ct;
            assert_eq!(valid, what == "valid", "{what}");
            assert_eq!(&kp[..] == want.as_slice(), valid, "{what}: K' vs Decaps");
        }
    }

    #[test]
    fn stream_seed_is_the_wardens_lattice_seed() {
        let (key, ctx) = ([0xA5u8; 32], [0x3Cu8; 32]);
        for index in [1u8, 2, 16, 255] {
            let want = wardens_crypto::lattice_seed(
                &wardens_crypto::SharedKey::from_bytes(key),
                &ctx,
                index,
            );
            assert_eq!(stream_seed(&key, &ctx, index), *want, "{index}");
        }
        assert_ne!(stream_seed(&key, &ctx, 1), stream_seed(&key, &ctx, 2));
    }
}
