//! The wardens zero-package traits (`wardens_protocol::zero`) over this crate's proof. The dealer
//! signs the package on the wardens side (`ZeroPackage::create`); the hub and every checker call
//! `ZeroPackage::check` (signature, dealer handle) before this verifier.

use wardens_crypto::{EncapsKey, os_rng};
use wardens_protocol::params::ElectionParams;
use wardens_protocol::zero::{self, ZeroError as WError};

use crate::native::{ZeroParams, deal_zero};
use crate::proof::{prove_zero, verify_zero};

/// Warden side: plug into `WardenConfig::zero_prover`.
pub struct WardensZeroProver;

/// Hub, warden and SDK side: plug into `HubConfig::zero_verifier`,
/// `WardenConfig::zero_verifier` and `Verifiers::zero`.
pub struct WardensZeroVerifier;

fn zero_params(p: &ElectionParams) -> ZeroParams {
    ZeroParams {
        eid: p.election_id,
        nu: p.nu,
        theta: p.theta,
        lanes: p.num_fields,
    }
}

impl zero::ZeroProver for WardensZeroProver {
    fn deal(
        &self,
        params: &ElectionParams,
        dealer: u8,
        eks: &[EncapsKey],
    ) -> Result<(Vec<u8>, Vec<u8>), WError> {
        let zp = zero_params(params);
        let fail = |e: &dyn core::fmt::Display| WError::Prover(e.to_string());
        let (package, witness) =
            deal_zero(&zp, dealer, eks, &mut os_rng()).map_err(|e| fail(&e))?;
        let proof = prove_zero(&zp, dealer, &package, &witness).map_err(|e| fail(&e))?;
        Ok((package, proof))
    }
}

impl zero::ZeroVerifier for WardensZeroVerifier {
    /// The proof binds `e` and `h`, not the encapsulations (as a ballot proof): a `ct_i` that
    /// does not open is resolved by warden `i`'s complaint, so `eks` is not read here.
    fn verify(
        &self,
        params: &ElectionParams,
        dealer: u8,
        _eks: &[Vec<u8>],
        package: &[u8],
        proof: &[u8],
    ) -> Result<(), WError> {
        verify_zero(&zero_params(params), dealer, package, proof)
            .map_err(|e| WError::Invalid(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use wardens_crypto::{KemDecapsKey, KemSeed, zero_handle};
    use wardens_protocol::package::parse_package;
    use wardens_protocol::params::{FLAG_VERIFIED, PARAMS_VERSION};
    use wardens_protocol::zero::{ZeroProver as _, ZeroVerifier as _};

    use super::*;

    fn params() -> ElectionParams {
        ElectionParams {
            version: PARAMS_VERSION,
            election_id: [0xE7; 32],
            organizer_nonce: [0; 32],
            nu: 4,
            theta: 2,
            quorum_q: 2,
            num_fields: 2,
            max_value: 1000,
            start: 0,
            end: 600,
            flags: FLAG_VERIFIED,
            organizer_pk: vec![],
            census_root: [0; 32],
            census_size: 4,
            committee: vec![],
            revotes: Default::default(),
        }
    }

    fn eks(nu: u8) -> Vec<EncapsKey> {
        let mut rng = StdRng::seed_from_u64(3);
        (0..nu)
            .map(|_| KemDecapsKey::from_seed(&KemSeed::generate(&mut rng)).encaps_key())
            .collect()
    }

    #[test]
    fn adapter_deals_and_verifies_through_the_wardens_traits() {
        let p = params();
        let keys = eks(p.nu);
        let (pkg, proof) = WardensZeroProver.deal(&p, 3, &keys).expect("deal");
        // A package v4 of this election under the dealer's zero handle.
        let parsed = parse_package(&p, &pkg).expect("parses");
        assert_eq!(parsed.handle, zero_handle(&p.election_id, 3));
        let ek: Vec<Vec<u8>> = keys.iter().map(|k| k.to_bytes()).collect();
        let v = WardensZeroVerifier;
        v.verify(&p, 3, &ek, &pkg, &proof).expect("verifies");

        let bad = |r: Result<(), WError>| matches!(r, Err(WError::Invalid(_)));
        assert!(bad(v.verify(&p, 2, &ek, &pkg, &proof)), "another dealer");
        assert!(bad(v.verify(&p, 0, &ek, &pkg, &proof)), "dealer 0");
        assert!(bad(v.verify(&p, 5, &ek, &pkg, &proof)), "dealer > nu");
        let mut e = pkg.clone();
        e[wardens_protocol::package::HEADER_LEN] ^= 1;
        assert!(bad(v.verify(&p, 3, &ek, &e, &proof)), "e changed");
        let mut other = p.clone();
        other.election_id[0] ^= 1;
        assert!(bad(v.verify(&other, 3, &ek, &pkg, &proof)), "election");
        other = p.clone();
        other.theta = 1;
        assert!(bad(v.verify(&other, 3, &ek, &pkg, &proof)), "degree bound");
        let mut flipped = proof.clone();
        let mid = flipped.len() / 2;
        flipped[mid] ^= 1;
        assert!(bad(v.verify(&p, 3, &ek, &pkg, &flipped)), "bit flip");
        let (pkg2, _) = WardensZeroProver.deal(&p, 3, &keys).expect("deal");
        assert!(bad(v.verify(&p, 3, &ek, &pkg2, &proof)), "another package");

        let refused = |r: Result<(Vec<u8>, Vec<u8>), WError>| matches!(r, Err(WError::Prover(_)));
        assert!(refused(WardensZeroProver.deal(&p, 0, &keys)), "dealer 0");
        assert!(refused(WardensZeroProver.deal(&p, 5, &keys)), "dealer > nu");
        assert!(
            refused(WardensZeroProver.deal(&p, 1, &keys[1..])),
            "nu - 1 keys"
        );
    }
}
