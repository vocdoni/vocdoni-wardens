//! The wardens complaint traits (`wardens_protocol::complaint`) over this crate's proof. The
//! callers pass `ek` from the verified key set and rebuild `ct`, ctx and `h` from the logged
//! package; the proof binds all of them and the index.

use wardens_crypto::{Ciphertext, Digest, KemSeed};
use wardens_protocol::complaint::{self, ComplaintError};
use wardens_protocol::params::ElectionParams;

use crate::proof::{prove_complaint, verify_complaint};

/// Warden side: plug into `WardenConfig::complaint_prover`.
pub struct WardensComplaintProver;

/// Hub, warden and SDK side: plug into `HubConfig::complaint_verifier`,
/// `WardenConfig::complaint_verifier` and the SDK's verified checks.
pub struct WardensComplaintVerifier;

/// The proof only needs `index >= 1`; a member of the committee also needs `index <= nu`.
fn in_committee(params: &ElectionParams, index: u8) -> Result<(), String> {
    if index == 0 || index > params.nu {
        return Err(format!("warden index {index} outside the committee"));
    }
    Ok(())
}

impl complaint::ComplaintProver for WardensComplaintProver {
    fn prove(
        &self,
        params: &ElectionParams,
        index: u8,
        seed: &KemSeed,
        ek: &[u8],
        ct: &Ciphertext,
        ctx: &Digest,
        h: &Digest,
    ) -> Result<Vec<u8>, ComplaintError> {
        in_committee(params, index).map_err(ComplaintError::Prover)?;
        prove_complaint(seed, ek, ct.as_bytes(), index, ctx, h)
            .map_err(|e| ComplaintError::Prover(e.to_string()))
    }
}

impl complaint::ComplaintVerifier for WardensComplaintVerifier {
    fn verify(
        &self,
        params: &ElectionParams,
        index: u8,
        ek: &[u8],
        ct: &Ciphertext,
        ctx: &Digest,
        h: &Digest,
        proof: &[u8],
    ) -> Result<(), ComplaintError> {
        in_committee(params, index).map_err(ComplaintError::Invalid)?;
        verify_complaint(ek, ct.as_bytes(), index, ctx, h, proof)
            .map_err(|e| ComplaintError::Invalid(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use wardens_crypto::{KemDecapsKey, warden_stream};
    use wardens_protocol::complaint::{ComplaintProver as _, ComplaintVerifier as _};
    use wardens_protocol::params::{FLAG_VERIFIED, PARAMS_VERSION};

    use super::*;

    const INDEX: u8 = 2;
    const CTX: Digest = [0xC7; 32];

    fn params() -> ElectionParams {
        ElectionParams {
            version: PARAMS_VERSION,
            election_id: [0xE2; 32],
            organizer_nonce: [0; 32],
            nu: 5,
            theta: 3,
            quorum_q: 3,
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

    fn key(b: u8) -> (KemSeed, Vec<u8>) {
        let seed = KemSeed::from_bytes(&[b; 64]);
        let ek = KemDecapsKey::from_seed(&seed).encaps_key().to_bytes();
        (seed, ek)
    }

    /// The e2e's bad package: `h` from the voter's first encapsulation, `ct` from a second.
    #[test]
    fn adapter_proves_and_verifies_through_the_wardens_traits() {
        let p = params();
        let (seed, ek) = key(0x11);
        let ekey = KemDecapsKey::from_seed(&seed).encaps_key();
        let mut rng = StdRng::seed_from_u64(7);
        let (ct, k) = ekey.encaps(&mut rng);
        let (bad_ct, bad_k) = ekey.encaps(&mut rng);
        let h = warden_stream(&k, &CTX, INDEX, 2).0;

        let refused = |r: Result<Vec<u8>, ComplaintError>, why: &str| match r {
            Err(ComplaintError::Prover(e)) => e.contains(why),
            _ => false,
        };
        let pv = WardensComplaintProver;
        let opens = pv.prove(&p, INDEX, &seed, &ek, &ct, &CTX, &h);
        assert!(refused(opens, "can open"), "honest package");
        let outside = pv.prove(&p, 0, &seed, &ek, &bad_ct, &CTX, &h);
        assert!(refused(outside, "outside"), "index 0");
        let outside = pv.prove(&p, 6, &seed, &ek, &bad_ct, &CTX, &h);
        assert!(refused(outside, "outside"), "index > nu");

        let proof = pv
            .prove(&p, INDEX, &seed, &ek, &bad_ct, &CTX, &h)
            .expect("complaint");
        let check = |p: &ElectionParams,
                     i: u8,
                     ek: &[u8],
                     ct: &Ciphertext,
                     ctx: &Digest,
                     h: &Digest,
                     proof: &[u8]| {
            WardensComplaintVerifier.verify(p, i, ek, ct, ctx, h, proof)
        };
        check(&p, INDEX, &ek, &bad_ct, &CTX, &h, &proof).expect("valid complaint");

        let bad = |r: Result<(), ComplaintError>| matches!(r, Err(ComplaintError::Invalid(_)));
        let (_, other_ek) = key(0x22);
        let opened_h = warden_stream(&bad_k, &CTX, INDEX, 2).0;
        let mut flipped = proof.clone();
        flipped[proof.len() / 2] ^= 1;
        let mut small = p.clone();
        small.nu = 1;
        assert!(
            bad(check(&p, 3, &ek, &bad_ct, &CTX, &h, &proof)),
            "another index"
        );
        assert!(
            bad(check(&small, INDEX, &ek, &bad_ct, &CTX, &h, &proof)),
            "index > nu"
        );
        assert!(
            bad(check(&p, INDEX, &other_ek, &bad_ct, &CTX, &h, &proof)),
            "another ek"
        );
        assert!(
            bad(check(&p, INDEX, &ek, &ct, &CTX, &h, &proof)),
            "another ct"
        );
        assert!(
            bad(check(&p, INDEX, &ek, &bad_ct, &[0xC8; 32], &h, &proof)),
            "another ctx"
        );
        assert!(
            bad(check(&p, INDEX, &ek, &bad_ct, &CTX, &opened_h, &proof)),
            "h that opens"
        );
        assert!(
            bad(check(&p, INDEX, &ek, &bad_ct, &CTX, &h, &flipped)),
            "bit flip"
        );
        assert!(bad(check(&p, INDEX, &ek, &bad_ct, &CTX, &h, &[])), "empty");
    }
}
