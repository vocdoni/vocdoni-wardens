//! Per-election ML-DSA-65 verifier constants of the CSP key: `tr`, `A = INTT_q(Â)` in coefficient
//! form, `t1·2^13`, and their Goldilocks evaluations at the roots of `X^256 + 1` (T_poly's AIR
//! constants `Â`, `T̂`).
use csp::CspPublicKey;

use crate::keccak_ref::shake256;
use crate::mldsa_ref::{D, K, L, MldsaError, N, expand_a, intt_q, pk_decode};
use crate::rq_ref::{eval_at_roots, roots};

pub use crate::rq_ref::PSI;

#[derive(Clone, PartialEq, Eq)]
pub struct CspVk {
    /// `SHAKE256(pk, 64)`.
    pub tr: [u8; 64],
    /// `A[i][j] = INTT_q(Â[i][j])`, coefficients in [0, q).
    pub a_coeff: Box<[[[u32; N]; L]; K]>,
    /// `t1_i·2^13`, coefficients in [0, q).
    pub t1_2d: Box<[[u32; N]; K]>,
    /// `w_k = ψ^(2k+1)`.
    pub roots: [u64; N],
    /// `A_ij(w_k)` at index `(i·L + j)·N + k`.
    pub a_eval: Vec<u64>,
    /// `(t1_i·2^13)(w_k)` at index `i·N + k`.
    pub t_eval: Vec<u64>,
}

impl CspVk {
    pub fn new(pk: &CspPublicKey) -> Result<CspVk, MldsaError> {
        CspVk::from_bytes(pk.as_bytes())
    }

    /// From an encoded ML-DSA-65 public key; only a wrong length fails (pkDecode is total).
    pub fn from_bytes(pk: &[u8]) -> Result<CspVk, MldsaError> {
        let (rho, t1) = pk_decode(pk)?;
        let mut tr = [0u8; 64];
        shake256(pk, &mut tr);
        let mut a_coeff = expand_a(&rho);
        for poly in a_coeff.iter_mut().flatten() {
            intt_q(poly);
        }
        let t1_2d = Box::new(t1.map(|p| p.map(|v| v << D)));
        let mut a_eval = Vec::with_capacity(K * L * N);
        for poly in a_coeff.iter().flatten() {
            a_eval.extend(eval_at_roots(&poly.map(u64::from)));
        }
        let mut t_eval = Vec::with_capacity(K * N);
        for poly in t1_2d.iter() {
            t_eval.extend(eval_at_roots(&poly.map(u64::from)));
        }
        Ok(CspVk {
            tr,
            a_coeff,
            t1_2d,
            roots: roots(),
            a_eval,
            t_eval,
        })
    }
}

impl core::fmt::Debug for CspVk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CspVk")
            .field("tr", &format_args!("{:02x?}", &self.tr[..8]))
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mldsa_ref::{PK_LEN, Q};
    use crate::rq_ref::eval_direct;

    fn vk() -> CspVk {
        let sk = csp::CspSigningKey::from_seed(&[7; 32]);
        CspVk::new(&sk.public_key()).unwrap()
    }

    #[test]
    fn evaluations_equal_direct_evaluation() {
        let vk = vk();
        for (pi, poly) in vk.a_coeff.iter().flatten().enumerate() {
            let f = poly.map(u64::from);
            for (k, &w) in vk.roots.iter().enumerate() {
                assert_eq!(vk.a_eval[pi * N + k], eval_direct(&f, w));
            }
        }
        for (i, poly) in vk.t1_2d.iter().enumerate() {
            let f = poly.map(u64::from);
            for (k, &w) in vk.roots.iter().enumerate() {
                assert_eq!(vk.t_eval[i * N + k], eval_direct(&f, w));
            }
        }
    }

    #[test]
    fn coefficients_are_canonical_and_tr_is_shake256() {
        let sk = csp::CspSigningKey::from_seed(&[7; 32]);
        let pk = sk.public_key();
        let vk = CspVk::new(&pk).unwrap();
        assert!(
            vk.a_coeff
                .iter()
                .flatten()
                .flatten()
                .all(|&v| i64::from(v) < Q)
        );
        assert!(
            vk.t1_2d
                .iter()
                .flatten()
                .all(|&v| i64::from(v) < Q && v % (1 << D) == 0)
        );
        let mut tr = [0u8; 64];
        shake256(pk.as_bytes(), &mut tr);
        assert_eq!(vk.tr, tr);
        assert_eq!(
            CspVk::from_bytes(&[0; PK_LEN - 1]),
            Err(MldsaError::PkDecode)
        );
        assert!(!format!("{vk:?}").contains("a_coeff"));
    }
}
