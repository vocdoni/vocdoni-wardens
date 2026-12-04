//! Native ML-DSA-65 verification (FIPS 204, decoding rules of ml-dsa 0.1.2) that emits the full
//! witness of R-MLDSA: `z`, hints, `c`, the F10 Decompose representation `(r1, r0)`, quotients,
//! `w1`, μ and every Keccak permutation input of the sponge tables.
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::cspvk::CspVk;
use crate::keccak_ref::Sponge;
use crate::rq_ref::lattice_y;

pub const Q: i64 = 8_380_417;
pub const GAMMA2: i64 = 261_888;
/// `2γ2`, the Decompose modulus α.
pub const ALPHA: i64 = 2 * GAMMA2;
pub const GAMMA1: i64 = 1 << 19;
pub const BETA: i64 = 196;
/// `γ1 − β − 1`: a signature is valid only with `‖z‖∞ ≤ Z_BOUND`.
pub const Z_BOUND: i64 = GAMMA1 - BETA - 1;
pub const TAU: usize = 49;
pub const OMEGA: usize = 55;
pub const D: u32 = 13;
pub const N: usize = 256;
pub const K: usize = 6;
pub const L: usize = 5;
/// Honest `|quot|` bound for `quot = (Y − u)/q`, `|Y| ≤ (q−1)(5·256·Z_BOUND + τ)`, `u ∈ [−γ2, q−1−γ2]`.
pub const QUOT_BOUND: i64 = 670_836_450;
pub const PK_LEN: usize = 32 + K * 320;
pub const C_TILDE_LEN: usize = 48;
const Z_POLY_LEN: usize = 640;
const HINT_LEN: usize = OMEGA + K;
pub const SIG_LEN: usize = C_TILDE_LEN + L * Z_POLY_LEN + HINT_LEN;
pub const W1_ENC_LEN: usize = K * N / 2;
/// `"vocdoni-wardens v1 csp-credential" || 0x00 || eid || voter_id || weight u64 LE`.
pub const MSG_LEN: usize = 106;
/// Bytes of the SampleInBall squeeze block (one SHAKE256 rate).
pub const SIB_BLOCK: usize = 136;

const _: () = assert!(PK_LEN == wardens_crypto::USER_PK_LEN);
const _: () = assert!(SIG_LEN == wardens_crypto::USER_SIG_LEN);
const _: () = assert!(
    wardens_crypto::DOMAIN_PREFIX.len() + csp::CREDENTIAL_TAG.len() + 1 + csp::CREDENTIAL_TUPLE_LEN
        == MSG_LEN
);

const QU: u64 = Q as u64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MldsaError {
    #[error("malformed ml-dsa public key")]
    PkDecode,
    #[error("malformed ml-dsa signature")]
    SigDecode,
    #[error("malformed ml-dsa hint")]
    HintDecode,
    #[error("sampleinball needs more than one squeeze block")]
    Exhausted,
    #[error("ml-dsa signature rejected")]
    Reject,
}

/// The first SHAKE256 squeeze block of SampleInBall and, for its bytes 8..135, whether the byte
/// was accepted as a position `j` (false for rejected bytes and every byte after step 49).
#[derive(Zeroize)]
pub struct SibTrace {
    pub squeeze: [u8; SIB_BLOCK],
    pub accepts: [bool; 128],
}

/// Everything T_poly, T_keccak, T_sponge and T_sib need; secret, so no Debug or Clone.
/// Coefficient vectors are indexed `[poly][m]`; `keccak_inputs` holds 10 permutation input
/// states: 0, 1 = μ blocks, 2..8 = the blocks of `SHAKE256(μ || w1Encode(w1))`, 9 = SampleInBall.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MldsaWitness {
    pub z: [[i32; N]; L],
    pub h: [[bool; N]; K],
    pub c: [i8; N],
    pub c_tilde: [u8; C_TILDE_LEN],
    pub mu: [u8; 64],
    pub r1: [[u8; N]; K],
    pub r0: [[i32; N]; K],
    pub quot: [[i64; N]; K],
    pub w1: [[u8; N]; K],
    pub keccak_inputs: Vec<[u64; 25]>,
    pub sib: SibTrace,
}

impl MldsaWitness {
    /// `u_i[m] = r1·2γ2 + r0 + q·quot`, equal to the integer `Y_i[m]` of an honest witness.
    pub fn u(&self) -> [[i64; N]; K] {
        let mut u = [[0i64; N]; K];
        for (((ui, r1), r0), qt) in u
            .iter_mut()
            .zip(self.r1.iter())
            .zip(self.r0.iter())
            .zip(self.quot.iter())
        {
            for (((v, &a), &b), &c) in ui.iter_mut().zip(r1).zip(r0).zip(qt) {
                *v = i64::from(a) * ALPHA + i64::from(b) + Q * c;
            }
        }
        u
    }
}

/// The 106-byte message the CSP signs: `"vocdoni-wardens v1 csp-credential" || 0x00 || tuple`,
/// `tuple = eid || voter_id || weight u64 LE` (`csp::credential_tuple`).
pub fn credential_message(eid: &[u8; 32], voter_id: &[u8; 32], weight: u64) -> [u8; MSG_LEN] {
    let mut out = [0u8; MSG_LEN];
    let src = wardens_crypto::DOMAIN_PREFIX
        .bytes()
        .chain(csp::CREDENTIAL_TAG.bytes())
        .chain([0])
        .chain(eid.iter().copied())
        .chain(voter_id.iter().copied())
        .chain(weight.to_le_bytes());
    for (o, b) in out.iter_mut().zip(src) {
        *o = b;
    }
    out
}

// ---- arithmetic mod q -------------------------------------------------------------------

fn mulq(a: u32, b: u32) -> u32 {
    ((u64::from(a) * u64::from(b)) % QU) as u32
}

fn addq(a: u32, b: u32) -> u32 {
    ((u64::from(a) + u64::from(b)) % QU) as u32
}

fn subq(a: u32, b: u32) -> u32 {
    ((u64::from(a) + QU - u64::from(b)) % QU) as u32
}

/// `ZETAS[i] = 1753^BitRev8(i) mod q` (FIPS 204 Appendix B).
const ZETAS: [u32; N] = {
    let mut pow = [0u32; N];
    let mut cur = 1u64;
    let mut i = 0;
    while i < N {
        pow[i] = cur as u32;
        cur = cur * 1753 % QU;
        i += 1;
    }
    let mut out = [0u32; N];
    let mut i = 0;
    while i < N {
        out[i] = pow[(i as u8).reverse_bits() as usize];
        i += 1;
    }
    out
};

/// FIPS 204 Algorithm 41 (NTT) on coefficients in [0, q).
pub fn ntt_q(w: &mut [u32; N]) {
    let mut m = 0;
    let mut len = 128;
    while len >= 1 {
        for chunk in w.chunks_exact_mut(2 * len) {
            m += 1;
            let z = ZETAS.get(m).copied().unwrap_or(0);
            let (lo, hi) = chunk.split_at_mut(len);
            for (a, b) in lo.iter_mut().zip(hi.iter_mut()) {
                let t = mulq(z, *b);
                *b = subq(*a, t);
                *a = addq(*a, t);
            }
        }
        len /= 2;
    }
}

/// FIPS 204 Algorithm 42 (NTT^−1) on values in [0, q).
pub fn intt_q(w: &mut [u32; N]) {
    const INV_256: u32 = 8_347_681;
    let mut m = N;
    let mut len = 1;
    while len < N {
        for chunk in w.chunks_exact_mut(2 * len) {
            m -= 1;
            let z = (QU as u32) - ZETAS.get(m).copied().unwrap_or(0);
            let (lo, hi) = chunk.split_at_mut(len);
            for (a, b) in lo.iter_mut().zip(hi.iter_mut()) {
                let t = *a;
                *a = addq(t, *b);
                *b = mulq(z, subq(t, *b));
            }
        }
        len *= 2;
    }
    for x in w.iter_mut() {
        *x = mulq(*x, INV_256);
    }
}

// ---- encodings --------------------------------------------------------------------------

/// SimpleBitUnpack: 256 values of `bits` bits, little-endian; `None` on a wrong length.
fn unpack_bits(bytes: &[u8], bits: usize) -> Option<[u32; N]> {
    if bytes.len() != N * bits / 8 {
        return None;
    }
    let mut out = [0u32; N];
    let mut acc = 0u64;
    let mut have = 0;
    let mut it = bytes.iter();
    for o in out.iter_mut() {
        while have < bits {
            acc |= u64::from(*it.next()?) << have;
            have += 8;
        }
        *o = (acc & ((1 << bits) - 1)) as u32;
        acc >>= bits;
        have -= bits;
    }
    Some(out)
}

/// pkDecode (FIPS 204 Algorithm 23): `ρ` and `t1` (10-bit coefficients).
pub fn pk_decode(pk: &[u8]) -> Result<([u8; 32], [[u32; N]; K]), MldsaError> {
    if pk.len() != PK_LEN {
        return Err(MldsaError::PkDecode);
    }
    let (rho, t1_bytes) = pk.split_at_checked(32).ok_or(MldsaError::PkDecode)?;
    let rho: [u8; 32] = rho.try_into().map_err(|_| MldsaError::PkDecode)?;
    let mut t1 = [[0u32; N]; K];
    for (t, chunk) in t1.iter_mut().zip(t1_bytes.as_chunks::<320>().0) {
        *t = unpack_bits(chunk, 10).ok_or(MldsaError::PkDecode)?;
    }
    Ok((rho, t1))
}

/// HintBitUnpack with ml-dsa 0.1.2's rules (`Hint::bit_unpack`): cuts non-decreasing and at most
/// ω, indices strictly increasing within a polynomial, unused index bytes zero.
pub fn hint_unpack(y: &[u8]) -> Result<[[bool; N]; K], MldsaError> {
    if y.len() != HINT_LEN {
        return Err(MldsaError::HintDecode);
    }
    let (indices, cuts) = y.split_at_checked(OMEGA).ok_or(MldsaError::HintDecode)?;
    if cuts.windows(2).any(|w| w.first() > w.get(1)) {
        return Err(MldsaError::HintDecode);
    }
    let max_cut = usize::from(cuts.iter().copied().max().unwrap_or(0));
    let tail = indices.get(max_cut..).ok_or(MldsaError::HintDecode)?;
    if tail.iter().any(|&b| b != 0) {
        return Err(MldsaError::HintDecode);
    }
    let mut h = [[false; N]; K];
    let mut start = 0;
    for (hi, &end) in h.iter_mut().zip(cuts) {
        let end = usize::from(end);
        let idx = indices.get(start..end).ok_or(MldsaError::HintDecode)?;
        if idx.windows(2).any(|w| w.first() >= w.get(1)) {
            return Err(MldsaError::HintDecode);
        }
        for &j in idx {
            if let Some(b) = hi.get_mut(usize::from(j)) {
                *b = true;
            }
        }
        start = end;
    }
    Ok(h)
}

/// sigDecode (FIPS 204 Algorithm 27) plus ml-dsa 0.1.2's checks in `Signature::decode`: hints
/// first, then `‖z‖∞ < γ1 − β`. Returns `(c̃, z, h)`.
#[allow(clippy::type_complexity)]
pub fn sig_decode(
    sig: &[u8],
) -> Result<([u8; C_TILDE_LEN], Zeroizing<[[i32; N]; L]>, [[bool; N]; K]), MldsaError> {
    if sig.len() != SIG_LEN {
        return Err(MldsaError::SigDecode);
    }
    let (c_tilde, rest) = sig
        .split_at_checked(C_TILDE_LEN)
        .ok_or(MldsaError::SigDecode)?;
    let (z_bytes, h_bytes) = rest
        .split_at_checked(L * Z_POLY_LEN)
        .ok_or(MldsaError::SigDecode)?;
    let c_tilde: [u8; C_TILDE_LEN] = c_tilde.try_into().map_err(|_| MldsaError::SigDecode)?;
    let mut z = Zeroizing::new([[0i32; N]; L]);
    for (zj, chunk) in z.iter_mut().zip(z_bytes.as_chunks::<Z_POLY_LEN>().0) {
        let v = Zeroizing::new(unpack_bits(chunk, 20).ok_or(MldsaError::SigDecode)?);
        for (o, &x) in zj.iter_mut().zip(v.iter()) {
            *o = (GAMMA1 - i64::from(x)) as i32;
        }
    }
    let h = hint_unpack(h_bytes)?;
    if z.iter().flatten().any(|&v| i64::from(v).abs() > Z_BOUND) {
        return Err(MldsaError::SigDecode);
    }
    Ok((c_tilde, z, h))
}

/// w1Encode: 4-bit coefficients, two per byte, low nibble first.
pub fn w1_encode(w1: &[[u8; N]; K]) -> [u8; W1_ENC_LEN] {
    let mut out = [0u8; W1_ENC_LEN];
    for (o_poly, w_poly) in out.as_chunks_mut::<{ N / 2 }>().0.iter_mut().zip(w1.iter()) {
        for (o, pair) in o_poly.iter_mut().zip(w_poly.as_chunks::<2>().0) {
            let [lo, hi] = *pair;
            *o = (lo & 15) | ((hi & 15) << 4);
        }
    }
    out
}

// ---- sampling ---------------------------------------------------------------------------

/// CoeffFromThreeBytes (FIPS 204 Algorithm 14).
fn coeff_from_three_bytes(b: &[u8]) -> Option<u32> {
    let [b0, b1, b2] = *b else { return None };
    let z = (u32::from(b2 & 0x7F) << 16) | (u32::from(b1) << 8) | u32::from(b0);
    (z < QU as u32).then_some(z)
}

/// RejNTTPoly(ρ || s || r) for `Â[r][s]` (FIPS 204 Algorithms 30 and 32), in the NTT domain.
pub fn rej_ntt_poly(rho: &[u8; 32], r: u8, s: u8) -> [u32; N] {
    let mut xof = Sponge::shake128();
    xof.absorb(rho);
    xof.absorb(&[s, r]);
    let mut a = [0u32; N];
    let mut j = 0;
    let mut buf = [0u8; 3];
    while j < N {
        xof.squeeze(&mut buf);
        if let Some(x) = coeff_from_three_bytes(&buf) {
            if let Some(slot) = a.get_mut(j) {
                *slot = x;
            }
            j += 1;
        }
    }
    a
}

/// ExpandA: `Â[r][s]` for r < 6, s < 5, in the q-NTT domain.
pub fn expand_a(rho: &[u8; 32]) -> Box<[[[u32; N]; L]; K]> {
    let mut a = Box::new([[[0u32; N]; L]; K]);
    for (r, row) in a.iter_mut().enumerate() {
        for (s, poly) in row.iter_mut().enumerate() {
            *poly = rej_ntt_poly(rho, r as u8, s as u8);
        }
    }
    a
}

/// SampleInBall over one squeeze block (FIPS 204 Algorithm 29; a set sign bit gives −1): signs
/// from bytes 0..7, positions from bytes 8..135; `Exhausted` if 49 positions do not fit.
pub fn sample_in_ball_block(block: &[u8; SIB_BLOCK]) -> Result<([i8; N], [bool; 128]), MldsaError> {
    let (sign_bytes, bytes) = block.split_at(8);
    let signs = u64::from_le_bytes(sign_bytes.try_into().map_err(|_| MldsaError::Exhausted)?);
    let mut accepts = [false; 128];
    let mut c = [0i8; N];
    let mut stream = bytes.iter().zip(accepts.iter_mut());
    for i in (N - TAU)..N {
        let j = loop {
            let (&b, acc) = stream.next().ok_or(MldsaError::Exhausted)?;
            if usize::from(b) <= i {
                *acc = true;
                break usize::from(b);
            }
        };
        let cj = c.get(j).copied().unwrap_or(0);
        if let Some(slot) = c.get_mut(i) {
            *slot = cj;
        }
        if let Some(slot) = c.get_mut(j) {
            *slot = if (signs >> (i + TAU - N)) & 1 == 1 {
                -1
            } else {
                1
            };
        }
    }
    Ok((c, accepts))
}

// ---- Decompose / UseHint ----------------------------------------------------------------

/// Decompose (FIPS 204 Algorithm 36) of `r mod q` as the F10 representation: `r1 ∈ [0, 15]`,
/// `r0 ∈ [−γ2, γ2]`, `r0 = −γ2` only when `r1 = 0`, and `r1·2γ2 + r0 ≡ r (mod q)`.
pub fn decompose(r: u32) -> (u8, i32) {
    let r = i64::from(r) % Q;
    let t = (r + GAMMA2 - 1) / ALPHA;
    let u = r - ALPHA * t;
    if t == 16 {
        (0, (u - 1) as i32)
    } else {
        (t as u8, u as i32)
    }
}

/// UseHint (FIPS 204 Algorithm 40) for `r mod q`.
pub fn use_hint(h: bool, r: u32) -> u8 {
    let (r1, r0) = decompose(r);
    match (h, r0 > 0) {
        (false, _) => r1,
        (true, true) => (r1 + 1) % 16,
        (true, false) => (r1 + 15) % 16,
    }
}

// ---- verification -----------------------------------------------------------------------

/// ML-DSA-65 verification of `msg` under `vk` with an empty context, returning the witness.
/// Equal to ml-dsa 0.1.2's accept/reject except `Exhausted`, when SampleInBall needs a second
/// squeeze block (honest probability about 2^-140).
pub fn verify_with_witness(
    vk: &CspVk,
    msg: &[u8; MSG_LEN],
    sig: &[u8],
) -> Result<MldsaWitness, MldsaError> {
    let (c_tilde, z, h) = sig_decode(sig)?;

    // μ = SHAKE256(tr || 0x00 || 0x00 || M, 64): 172 bytes, two absorb blocks.
    let mut mu_xof = Sponge::shake256();
    mu_xof.absorb(&vk.tr);
    mu_xof.absorb(&[0, 0]);
    mu_xof.absorb(msg);
    let mut mu = [0u8; 64];
    mu_xof.squeeze(&mut mu);

    let mut sib_xof = Sponge::shake256();
    sib_xof.absorb(&c_tilde);
    let mut squeeze = [0u8; SIB_BLOCK];
    sib_xof.squeeze(&mut squeeze);
    let (c, accepts) = sample_in_ball_block(&squeeze)?;

    // Built in place so that every exit path zeroizes it.
    let mut w = MldsaWitness {
        z: *z,
        h,
        c,
        c_tilde,
        mu,
        r1: [[0; N]; K],
        r0: [[0; N]; K],
        quot: [[0; N]; K],
        w1: [[0; N]; K],
        keccak_inputs: Vec::with_capacity(10),
        sib: SibTrace { squeeze, accepts },
    };
    let y = Zeroizing::new(lattice_y(&vk.a_coeff, &vk.t1_2d, &w.z, &w.c));
    for i in 0..K {
        for m in 0..N {
            let v = y[i][m];
            let red = v.rem_euclid(Q) as u32;
            let (r1, r0) = decompose(red);
            w.r1[i][m] = r1;
            w.r0[i][m] = r0;
            w.quot[i][m] = (v - i64::from(r1) * ALPHA - i64::from(r0)) / Q;
            w.w1[i][m] = use_hint(w.h[i][m], red);
        }
    }

    let mut ct_xof = Sponge::shake256();
    ct_xof.absorb(&w.mu);
    ct_xof.absorb(Zeroizing::new(w1_encode(&w.w1)).as_slice());
    let mut ct = [0u8; C_TILDE_LEN];
    ct_xof.squeeze(&mut ct);
    if ct != w.c_tilde {
        return Err(MldsaError::Reject);
    }
    w.keccak_inputs.extend_from_slice(mu_xof.perm_inputs());
    w.keccak_inputs.extend_from_slice(ct_xof.perm_inputs());
    w.keccak_inputs.extend_from_slice(sib_xof.perm_inputs());
    Ok(w)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FIPS 204 Algorithm 36 written literally (mod± then the `r+ − r0 = q − 1` corner).
    fn decompose_fips(r: i64) -> (i64, i64) {
        let rp = r.rem_euclid(Q);
        let mut r0 = rp.rem_euclid(ALPHA);
        if r0 > GAMMA2 {
            r0 -= ALPHA;
        }
        if rp - r0 == Q - 1 {
            (0, r0 - 1)
        } else {
            ((rp - r0) / ALPHA, r0)
        }
    }

    /// FIPS 204 Algorithm 40 written literally, `m = (q − 1)/(2γ2)`.
    fn use_hint_fips(h: bool, r: i64) -> i64 {
        let m = (Q - 1) / ALPHA;
        let (r1, r0) = decompose_fips(r);
        if h && r0 > 0 {
            (r1 + 1).rem_euclid(m)
        } else if h {
            (r1 - 1).rem_euclid(m)
        } else {
            r1
        }
    }

    #[test]
    fn decompose_and_use_hint_over_all_residues() {
        let mut minus_gamma2 = 0;
        for r in 0..Q as u32 {
            let (r1, r0) = decompose(r);
            assert_eq!(
                (i64::from(r1), i64::from(r0)),
                decompose_fips(i64::from(r)),
                "r {r}"
            );
            // The F10 representation: one value per residue.
            assert!(r1 <= 15 && i64::from(r0).abs() <= GAMMA2, "r {r}");
            if i64::from(r0) == -GAMMA2 {
                assert_eq!(r1, 0, "r {r}");
                minus_gamma2 += 1;
            }
            let red = i64::from(r1) * ALPHA + i64::from(r0);
            assert!((-GAMMA2..=Q - 1 - GAMMA2).contains(&red));
            assert_eq!(red.rem_euclid(Q), i64::from(r));
            for h in [false, true] {
                assert_eq!(i64::from(use_hint(h, r)), use_hint_fips(h, i64::from(r)));
            }
        }
        assert_eq!(minus_gamma2, 1);
        // |{(r1, r0)}| = 16·(2γ2 + 1) − 15 = q, and the map r → (r1, r0) is injective: unique.
        assert_eq!(16 * (ALPHA + 1) - 15, Q);
    }

    #[test]
    fn decompose_and_use_hint_corners() {
        let g = GAMMA2 as u32;
        let q = Q as u32;
        assert_eq!(decompose(0), (0, 0));
        assert_eq!(decompose(g), (0, GAMMA2 as i32));
        assert_eq!(decompose(g + 1), (1, -(GAMMA2 as i32) + 1));
        assert_eq!(decompose(q - g), (0, -(GAMMA2 as i32)));
        assert_eq!(decompose(q - 1), (0, -1));
        // r1 = 15 with r0 > 0 goes up to 0; r1 = 0 with r0 ≤ 0 goes down to 15.
        let r15 = 15 * ALPHA as u32 + 5;
        assert_eq!(decompose(r15), (15, 5));
        assert_eq!(use_hint(true, r15), 0);
        assert_eq!(use_hint(true, 0), 15);
        assert_eq!(use_hint(true, q - 1), 15);
        assert_eq!(use_hint(true, q - g), 15);
        assert_eq!(use_hint(true, g), 1);
        assert_eq!(use_hint(true, g + 1), 0);
        assert_eq!(use_hint(false, g + 1), 1);
    }

    #[test]
    fn ntt_inverse_is_identity_and_multiplies_negacyclically() {
        let f: [u32; N] = core::array::from_fn(|i| (i as u32 * 7919 + 3) % QU as u32);
        let g: [u32; N] = core::array::from_fn(|i| (i as u32 * 104_729 + 11) % QU as u32);
        let mut x = f;
        ntt_q(&mut x);
        assert_ne!(x, f);
        intt_q(&mut x);
        assert_eq!(x, f);
        let (mut fh, mut gh) = (f, g);
        ntt_q(&mut fh);
        ntt_q(&mut gh);
        let mut prod: [u32; N] = core::array::from_fn(|i| mulq(fh[i], gh[i]));
        intt_q(&mut prod);
        let mut want = [0i64; N];
        crate::rq_ref::negacyclic_mul_add(&mut want, &f.map(i64::from), &g.map(i64::from));
        assert_eq!(prod, want.map(|v| v.rem_euclid(Q) as u32));
    }

    #[test]
    fn hint_unpack_rules() {
        let mut y = [0u8; HINT_LEN];
        assert_eq!(hint_unpack(&y).unwrap(), [[false; N]; K]);
        // 55 hints: the maximum.
        for (i, b) in y.iter_mut().take(OMEGA).enumerate() {
            *b = i as u8;
        }
        y[OMEGA..].copy_from_slice(&[10, 20, 30, 40, 50, 55]);
        let h = hint_unpack(&y).unwrap();
        assert_eq!(h.iter().flatten().filter(|b| **b).count(), 55);
        assert!(h[1][10] && !h[1][9]);
        let bad = |f: &dyn Fn(&mut [u8; HINT_LEN])| {
            let mut b = y;
            f(&mut b);
            hint_unpack(&b).unwrap_err()
        };
        assert_eq!(bad(&|b| b[OMEGA + 5] = 56), MldsaError::HintDecode);
        assert_eq!(bad(&|b| b[OMEGA + 2] = 9), MldsaError::HintDecode);
        assert_eq!(bad(&|b| b[11] = 10), MldsaError::HintDecode);
        assert_eq!(bad(&|b| b[OMEGA + 5] = 54), MldsaError::HintDecode);
        assert_eq!(hint_unpack(&y[1..]).unwrap_err(), MldsaError::HintDecode);
    }

    #[test]
    fn credential_message_matches_signing_message() {
        let (eid, vid) = ([0xA5; 32], [0x5A; 32]);
        for weight in [1, 7, u64::from(u32::MAX), u64::MAX] {
            let tuple = csp::credential_tuple(&eid, &vid, weight);
            let want = wardens_crypto::signing_message(csp::CREDENTIAL_TAG, &tuple);
            assert_eq!(credential_message(&eid, &vid, weight).to_vec(), want);
        }
    }

    /// Algorithm 29 with an unbounded squeeze, as ml-dsa runs it.
    fn sample_in_ball_unbounded(seed: &[u8]) -> [i8; N] {
        let mut xof = Sponge::shake256();
        xof.absorb(seed);
        let mut s = [0u8; 8];
        xof.squeeze(&mut s);
        let signs = u64::from_le_bytes(s);
        let mut c = [0i8; N];
        for i in (N - TAU)..N {
            let mut b = [0u8];
            xof.squeeze(&mut b);
            while usize::from(b[0]) > i {
                xof.squeeze(&mut b);
            }
            let j = usize::from(b[0]);
            c[i] = c[j];
            c[j] = if (signs >> (i + TAU - N)) & 1 == 1 {
                -1
            } else {
                1
            };
        }
        c
    }

    #[test]
    fn sample_in_ball_block_equals_unbounded_sampling() {
        for n in 0..300u32 {
            let seed: Vec<u8> = (0..C_TILDE_LEN as u32)
                .map(|i| (i * 13 + n * 101) as u8)
                .collect();
            let mut block = [0u8; SIB_BLOCK];
            crate::keccak_ref::shake256(&seed, &mut block);
            let (c, accepts) = sample_in_ball_block(&block).unwrap();
            assert_eq!(c, sample_in_ball_unbounded(&seed));
            assert_eq!(accepts.iter().filter(|a| **a).count(), TAU);
            assert_eq!(c.iter().filter(|v| **v != 0).count(), TAU);
        }
    }

    #[test]
    fn sample_in_ball_block_exhaustion() {
        // Rows 0..46 (bytes 8..54) accept 0 for i = 207..253; i = 254 rejects every 255.
        let mut block = [0xFFu8; SIB_BLOCK];
        block[..8].fill(0);
        block[8..55].fill(0);
        assert_eq!(
            sample_in_ball_block(&block).unwrap_err(),
            MldsaError::Exhausted
        );
        // i = 254 accepts byte 134 and i = 255 (which accepts any byte) the last one, 135.
        block[134] = 1;
        let (c, accepts) = sample_in_ball_block(&block).unwrap();
        assert!(accepts[..47].iter().all(|a| *a) && accepts[126] && accepts[127]);
        assert_eq!(accepts.iter().filter(|a| **a).count(), TAU);
        assert_eq!(c.iter().filter(|v| **v != 0).count(), TAU);
        // Sign bits are zero: every non-zero coefficient is +1.
        assert!(c.iter().all(|v| *v >= 0));
        // All 128 candidates rejected from the start.
        block[8..].fill(0xFF);
        assert_eq!(
            sample_in_ball_block(&block).unwrap_err(),
            MldsaError::Exhausted
        );
    }

    #[test]
    fn quot_bound_is_the_honest_extreme() {
        let y_max = (Q - 1) * (5 * 256 * Z_BOUND + TAU as i64);
        assert_eq!(y_max, 5_621_889_181_016_064);
        // quot = (Y − u)/q with u ∈ [−γ2, q − 1 − γ2].
        assert!((y_max + GAMMA2) / Q <= QUOT_BOUND);
        assert!((y_max + Q - 1 - GAMMA2) / Q <= QUOT_BOUND);
        const { assert!(QUOT_BOUND < 1 << 30) };
    }
}
