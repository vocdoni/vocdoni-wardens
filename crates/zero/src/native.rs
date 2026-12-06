//! Native reference of the zero-sharing relation (README §Relation): the dealer handle `t_d`, the
//! zero package (package v4 layout), the dealer's witness and the per-warden opening.

use ballot::keccak_ref::shake256;
use ballot::shake_ref::{MAX_SHAKE_LANES, ShakePerm, commitment, mask_lane, rate_block};
use rand_core::CryptoRng;
use wardens_crypto::{CT_LEN, EncapsKey, Fp, P, ballot_ctx, eval_poly, warden_stream};
use wardens_protocol::package::pkg_digest;
use wardens_protocol::params::MAX_NU;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Header kind of the dealer handle, `76 02 0C 00`.
pub const KIND_DEALER: u8 = 0x0C;
/// Package v4: the v3 layout with the handle `t` in the voter_id slot.
pub const ZERO_PACKAGE_VERSION: u8 = 4;
/// `version || eid || t || nonce`.
pub const HEADER_LEN: usize = 97;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NativeError {
    #[error("nu outside 1..=16, theta 0, 2 theta - 1 > nu, or lanes outside 1..=6")]
    Params,
    #[error("dealer index outside 1..=nu")]
    Dealer,
    #[error("zero package: {0}")]
    Package(&'static str),
    #[error("the witness does not have the statement's shape")]
    Shape,
    #[error("warden {0}: h does not match the key")]
    H(u8),
    #[error("warden {0}: e is not the zero share plus the mask")]
    Share(u8),
}

/// `t_d = SHAKE256(76 02 0C 00 || eid || d)[0..32]`.
pub fn dealer_handle(eid: &[u8; 32], dealer: u8) -> [u8; 32] {
    let mut m = [0u8; 37];
    m[..4].copy_from_slice(&[0x76, 0x02, KIND_DEALER, 0x00]);
    m[4..36].copy_from_slice(eid);
    m[36] = dealer;
    let mut t = [0u8; 32];
    shake256(&m, &mut t);
    t
}

/// The election side of a zero proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZeroParams {
    pub eid: [u8; 32],
    pub nu: u8,
    pub theta: u8,
    pub lanes: u8,
}

impl ZeroParams {
    /// Refuses a degree bound the committee cannot pin down: `2(θ − 1)` must be below `ν`.
    pub fn check(&self) -> Result<(), NativeError> {
        let ok = (1..=MAX_NU).contains(&self.nu)
            && self.theta >= 1
            && 2 * usize::from(self.theta) - 1 <= usize::from(self.nu)
            && (1..=MAX_SHAKE_LANES).contains(&usize::from(self.lanes));
        ok.then_some(()).ok_or(NativeError::Params)
    }

    /// The degree bound `2(θ − 1)`, the number of free coefficients per lane.
    pub fn degree(&self) -> usize {
        2 * usize::from(self.theta).saturating_sub(1)
    }

    /// `97 + ν·(8L + CT_LEN + 32)`.
    pub fn package_len(&self) -> usize {
        let (nu, l) = (usize::from(self.nu), usize::from(self.lanes));
        HEADER_LEN + nu * (8 * l + CT_LEN + 32)
    }

    pub fn check_dealer(&self, dealer: u8) -> Result<(), NativeError> {
        (1..=self.nu)
            .contains(&dealer)
            .then_some(())
            .ok_or(NativeError::Dealer)
    }
}

/// What the zero proof binds, built by the verifier from the package bytes: header fields, the
/// ctx and package digest it computes, `e` (warden-major) and `h`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZeroPublic {
    pub eid: [u8; 32],
    pub t: [u8; 32],
    pub nonce: [u8; 32],
    pub ctx: [u8; 32],
    pub digest: [u8; 32],
    pub e: Vec<u64>,
    pub h: Vec<[u8; 32]>,
}

impl ZeroPublic {
    /// Strict parse of dealer `dealer`'s package: exact length, version 4, this election, the
    /// dealer's handle, canonical `e`. `ctx` and the digest are computed here, never taken.
    pub fn from_package(
        params: &ZeroParams,
        dealer: u8,
        bytes: &[u8],
    ) -> Result<Self, NativeError> {
        params.check()?;
        params.check_dealer(dealer)?;
        if bytes.len() != params.package_len() {
            return Err(NativeError::Package("length"));
        }
        if bytes[0] != ZERO_PACKAGE_VERSION {
            return Err(NativeError::Package("version"));
        }
        let field = |at: usize| -> [u8; 32] { bytes[at..at + 32].try_into().unwrap_or([0; 32]) };
        let (eid, t, nonce) = (field(1), field(33), field(65));
        if eid != params.eid {
            return Err(NativeError::Package("another election"));
        }
        if t != dealer_handle(&eid, dealer) {
            return Err(NativeError::Package("not the dealer's handle"));
        }
        let (nu, l) = (usize::from(params.nu), usize::from(params.lanes));
        let e_end = HEADER_LEN + 8 * nu * l;
        let e = bytes[HEADER_LEN..e_end]
            .as_chunks::<8>()
            .0
            .iter()
            .map(|b| u64::from_le_bytes(*b))
            .collect::<Vec<_>>();
        if e.iter().any(|&x| x >= P) {
            return Err(NativeError::Package("non-canonical e"));
        }
        let h = bytes[e_end + nu * CT_LEN..].as_chunks::<32>().0.to_vec();
        Ok(Self {
            eid,
            t,
            nonce,
            ctx: ballot_ctx(&eid, &t, &nonce),
            digest: pkg_digest(bytes),
            e,
            h,
        })
    }
}

/// The dealer's secrets: `coeffs[l]` are `a_{l,1..=2(θ−1)}` (the constant is 0 by construction),
/// `keys[i − 1]` is `K_i`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ZeroWitness {
    pub coeffs: Vec<Vec<u64>>,
    pub keys: Vec<[u8; 32]>,
}

impl ZeroWitness {
    pub fn check(&self, params: &ZeroParams) -> Result<(), NativeError> {
        let ok = self.keys.len() == usize::from(params.nu)
            && self.coeffs.len() == usize::from(params.lanes)
            && (self.coeffs.iter()).all(|c| c.len() == params.degree() && c.iter().all(|&x| x < P));
        ok.then_some(()).ok_or(NativeError::Shape)
    }

    /// `Z_l(i) = Σ_{k ≥ 1} a_{l,k}·i^k`.
    pub fn share(&self, lane: usize, warden: u8) -> u64 {
        let c: Zeroizing<Vec<Fp>> = Zeroizing::new(
            core::iter::once(Fp::ZERO)
                .chain(self.coeffs[lane].iter().map(|&x| Fp::from_u64_reduced(x)))
                .collect(),
        );
        eval_poly(&c, Fp::from(warden)).value()
    }
}

/// Warden `i`'s stream permutation over `ctx`, in T_zero row order.
pub fn schedule(ctx: &[u8; 32], keys: &[[u8; 32]]) -> Vec<ShakePerm> {
    (1u8..)
        .zip(keys)
        .map(|(i, k)| ShakePerm::of_block(i, &rate_block(i, k, ctx)))
        .collect()
}

/// The relation: for every warden `i` and lane `l`, `h_i` opens under `K_i` and
/// `e_{i,l} = Z_l(i) + mask_{i,l}`.
pub fn check_zero(params: &ZeroParams, p: &ZeroPublic, w: &ZeroWitness) -> Result<(), NativeError> {
    params.check()?;
    w.check(params)?;
    let (nu, lanes) = (usize::from(params.nu), usize::from(params.lanes));
    if p.e.len() != nu * lanes || p.h.len() != nu {
        return Err(NativeError::Shape);
    }
    for (r, perm) in schedule(&p.ctx, &w.keys).iter().enumerate() {
        let i = perm.warden;
        if commitment(&perm.output) != p.h[r] {
            return Err(NativeError::H(i));
        }
        for l in 0..lanes {
            let mask = mask_lane(&perm.output, l).ok_or(NativeError::Shape)?;
            let e = (Fp::from_u64_reduced(w.share(l, i)) + Fp::from_u64_reduced(mask)).value();
            if e != p.e[r * lanes + l] {
                return Err(NativeError::Share(i));
            }
        }
    }
    Ok(())
}

/// Dealer `dealer`'s zero package for the committee keys `eks` (warden order) and its witness:
/// fresh coefficients, nonce and ML-KEM keys from `rng`.
pub fn deal_zero<R: CryptoRng + ?Sized>(
    params: &ZeroParams,
    dealer: u8,
    eks: &[EncapsKey],
    rng: &mut R,
) -> Result<(Vec<u8>, ZeroWitness), NativeError> {
    params.check()?;
    params.check_dealer(dealer)?;
    if eks.len() != usize::from(params.nu) {
        return Err(NativeError::Shape);
    }
    let lanes = usize::from(params.lanes);
    let coeffs = (0..lanes)
        .map(|_| {
            (0..params.degree())
                .map(|_| Fp::random(rng).value())
                .collect()
        })
        .collect();
    let mut nonce = [0u8; 32];
    rng.fill_bytes(&mut nonce);
    let t = dealer_handle(&params.eid, dealer);
    let ctx = ballot_ctx(&params.eid, &t, &nonce);
    let mut w = ZeroWitness {
        coeffs,
        keys: Vec::with_capacity(eks.len()),
    };
    let mut out = Vec::with_capacity(params.package_len());
    out.push(ZERO_PACKAGE_VERSION);
    out.extend_from_slice(&params.eid);
    out.extend_from_slice(&t);
    out.extend_from_slice(&nonce);
    let mut cts = Vec::with_capacity(eks.len() * CT_LEN);
    let mut hs = Vec::with_capacity(eks.len() * 32);
    for (i, ek) in (1u8..).zip(eks) {
        let (ct, k) = ek.encaps(rng);
        let (h, masks) = warden_stream(&k, &ctx, i, lanes);
        for (l, m) in masks.iter().enumerate() {
            let e = Fp::from_u64_reduced(w.share(l, i)) + *m;
            out.extend_from_slice(&e.to_le_bytes());
        }
        cts.extend_from_slice(ct.as_bytes());
        hs.extend_from_slice(&h);
        w.keys.push(*k.as_bytes());
    }
    out.extend_from_slice(&cts);
    out.extend_from_slice(&hs);
    Ok((out, w))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex32(s: &str) -> [u8; 32] {
        let v: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        v.try_into().unwrap()
    }

    /// Output of `scripts/kat.py` (Python `hashlib.shake_256`, no shared code).
    #[rustfmt::skip]
    mod kat {
        pub(super) const HANDLES: [(&str, u8, &str); 3] = [
            ("26999eae7379ae1899259847f603d2cbcf130f065aa9eb9ba95f9d70b869b3da", 1, "11f60da9a813f727d5296be287a4bed768d25c2e2d75fa3acde322b2ba4af902"),
            ("47f04560c7c2e04e83cd6bcc51149b3fd3d37baf576ba02b025271d2fddf2473", 7, "2e748b6d3d70c2e57ff46041801da66913f3c001e600cc7c1173c5458de3a2a1"),
            ("cdf22777ab80cb9f8552f91a108882bef297da29ec8ecf6862e7d7b2ae3d099d", 16, "3acc454a76d21a10af4bd7705cd45713e3538bea1493750da509267f97600a7c"),
        ];
        pub(super) const CTX: &str = "820cd649d626bcbd3fb34fa8056b049c743d6fa3f18ebad37e7ef02b056bee0e";
        pub(super) const COEFFS: [[u64; 4]; 2] = [[999986, 1999989, 2999992, 3999995], [1999989, 3999995, 6000001, 8000007]];
        /// `(K_i, h_i, e_i)` for i = 1..=5.
        pub(super) const WARDENS: [(&str, &str, [u64; 2]); 5] = [
            ("ea2d2b6820c8b25a67f28fb3eb154a1ecd97ad01ce0a9bc0889668dca1115b0c",
             "4a92aad1802ba9c1bb4e41e36407dd9f940e254d8de25270b083801b5d9f539e", [9474639139686321388, 9822635287153660689]),
            ("51521205bcb937e58e89a2edc91d994fe77e9d5658652e7292e6d7313c07acef",
             "8a0f5c126ddb63369715e29c912fce602c2ffc18a2fab30ffe0dd9be07dbe8f4", [12306809277293873591, 953166274676133514]),
            ("632953e3bfa72e128c1b98c1a793aba695c11179902ef071d665bbeebf221a59",
             "cd4b3a4ddebd43eac86477d23b746a7f45bfddd1c3f4e8685597ff021c425818", [16195344962095404732, 15184433718249592813]),
            ("2f1a237b9eb3f7ae8a909ee3f5e93f025650bb0363d23af57dde8bad8bde87e5",
             "fbbf7ef550321e759740b38edeff5d41f1395e37d832165226074d0460d145b4", [1196975643794332193, 1084838183177287713]),
            ("9f85520f1860116f72d1f757a39cf6601ef917f6410b24752ac734d9f366d4b1",
             "e36dc50ffa7a6a1c6fe4c9143faecb57b8ad80ad1ca584b2ab8cc139c8af1d3f", [15756802042186386246, 3211279268614259808]),
        ];
    }

    #[test]
    fn python_kats() {
        for (eid, d, t) in kat::HANDLES {
            assert_eq!(dealer_handle(&hex32(eid), d), hex32(t), "dealer {d}");
        }
        let params = ZeroParams {
            eid: [0; 32],
            nu: 5,
            theta: 3,
            lanes: 2,
        };
        let w = ZeroWitness {
            coeffs: kat::COEFFS.iter().map(|c| c.to_vec()).collect(),
            keys: kat::WARDENS.iter().map(|x| hex32(x.0)).collect(),
        };
        let p = ZeroPublic {
            eid: [0; 32],
            t: [0; 32],
            nonce: [0; 32],
            ctx: hex32(kat::CTX),
            digest: [0; 32],
            e: kat::WARDENS.iter().flat_map(|x| x.2).collect(),
            h: kat::WARDENS.iter().map(|x| hex32(x.1)).collect(),
        };
        check_zero(&params, &p, &w).unwrap();
        // Shares of the polynomial with its constant set to 1 are refused.
        let mut q = p.clone();
        for i in 0..5 {
            q.e[2 * i] = (q.e[2 * i] + 1) % P;
        }
        assert_eq!(check_zero(&params, &q, &w), Err(NativeError::Share(1)));
    }

    #[test]
    fn params_and_package_are_checked() {
        let ok = ZeroParams {
            eid: [1; 32],
            nu: 5,
            theta: 3,
            lanes: 2,
        };
        ok.check().unwrap();
        assert_eq!(ok.degree(), 4);
        for bad in [
            ZeroParams { nu: 0, ..ok },
            ZeroParams { nu: 17, ..ok },
            ZeroParams { theta: 0, ..ok },
            ZeroParams { theta: 4, ..ok },
            ZeroParams { lanes: 0, ..ok },
            ZeroParams { lanes: 7, ..ok },
        ] {
            assert_eq!(bad.check(), Err(NativeError::Params), "{bad:?}");
        }
        assert_eq!(
            ZeroParams {
                theta: 1,
                nu: 1,
                ..ok
            }
            .degree(),
            0
        );
        let mut bytes = vec![0u8; ok.package_len()];
        bytes[0] = ZERO_PACKAGE_VERSION;
        bytes[1..33].copy_from_slice(&ok.eid);
        bytes[33..65].copy_from_slice(&dealer_handle(&ok.eid, 2));
        ZeroPublic::from_package(&ok, 2, &bytes).unwrap();
        let err = |b: &[u8], d: u8| ZeroPublic::from_package(&ok, d, b).err();
        assert_eq!(err(&bytes, 0), Some(NativeError::Dealer));
        assert_eq!(err(&bytes, 6), Some(NativeError::Dealer));
        assert_eq!(
            err(&bytes, 3),
            Some(NativeError::Package("not the dealer's handle"))
        );
        assert_eq!(err(&bytes[1..], 2), Some(NativeError::Package("length")));
        let mut b = bytes.clone();
        b[0] = 3;
        assert_eq!(err(&b, 2), Some(NativeError::Package("version")));
        b = bytes.clone();
        b[1] ^= 1;
        assert_eq!(err(&b, 2), Some(NativeError::Package("another election")));
        b = bytes.clone();
        b[HEADER_LEN..HEADER_LEN + 8].copy_from_slice(&P.to_le_bytes());
        assert_eq!(err(&b, 2), Some(NativeError::Package("non-canonical e")));
    }
}
