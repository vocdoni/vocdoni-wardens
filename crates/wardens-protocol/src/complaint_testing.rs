//! Test-only complaint pair (feature `test-complaints`). The "proof" is a tag over the
//! statement and proves nothing by itself; the verifier is sound because it decapsulates with
//! the warden's seed, found through a test-only lookup, and accepts only a `Seed` claim equal to
//! that decapsulation's seed. [`crate::complaint::verify_complaint`] refuses a seed that opens.
use std::sync::Arc;

use wardens_crypto::{Ciphertext, Digest, KemDecapsKey, KemSeed, h, lattice_seed};

use crate::complaint::{
    ComplaintClaim, ComplaintError, ComplaintProver, ComplaintVerifier, encode_complaint,
};
use crate::params::ElectionParams;

/// The seed whose encapsulation key is `ek`, if the test knows it.
pub type SeedLookup = Arc<dyn Fn(&[u8]) -> Option<KemSeed> + Send + Sync>;

/// The tag [`TagComplaintProver`] returns for a statement and its claim.
pub fn complaint_tag(
    index: u8,
    ek: &[u8],
    ct: &Ciphertext,
    ctx: &Digest,
    claim: &ComplaintClaim,
) -> Vec<u8> {
    let claim = encode_complaint(claim, ct, &[]);
    h(
        "test-complaint",
        &[&[index], ek, ct.as_bytes(), ctx, &claim],
    )
    .to_vec()
}

/// Claims the seed of its own decapsulation, for any ciphertext (the checks decide).
pub struct TagComplaintProver;

impl ComplaintProver for TagComplaintProver {
    fn prove(
        &self,
        _params: &ElectionParams,
        index: u8,
        seed: &KemSeed,
        ek: &[u8],
        ct: &Ciphertext,
        ctx: &Digest,
    ) -> Result<(ComplaintClaim, Vec<u8>), ComplaintError> {
        let s = lattice_seed(&KemDecapsKey::from_seed(seed).decaps(ct), ctx, index);
        let claim = ComplaintClaim::Seed(*s);
        let tag = complaint_tag(index, ek, ct, ctx, &claim);
        Ok((claim, tag))
    }
}

pub struct DecapsComplaintVerifier {
    seeds: SeedLookup,
}

impl DecapsComplaintVerifier {
    /// Test-only: the verifier learns the committee's seeds through `seeds`.
    pub fn new(seeds: SeedLookup) -> DecapsComplaintVerifier {
        DecapsComplaintVerifier { seeds }
    }
}

impl ComplaintVerifier for DecapsComplaintVerifier {
    fn verify(
        &self,
        _params: &ElectionParams,
        index: u8,
        ek: &[u8],
        ct: &Ciphertext,
        ctx: &Digest,
        claim: &ComplaintClaim,
        proof: &[u8],
    ) -> Result<(), ComplaintError> {
        let bad = |why: &str| Err(ComplaintError::Invalid(why.into()));
        if proof != complaint_tag(index, ek, ct, ctx, claim).as_slice() {
            return bad("not a proof of this statement");
        }
        let ComplaintClaim::Seed(s) = claim else {
            return bad("the test pair proves seed claims only");
        };
        let Some(seed) = (self.seeds)(ek) else {
            return bad("unknown encapsulation key");
        };
        let dk = KemDecapsKey::from_seed(&seed);
        if dk.encaps_key().to_bytes() != ek {
            return bad("seed is not for this key");
        }
        if *lattice_seed(&dk.decaps(ct), ctx, index) != *s {
            return bad("the claimed seed is not the decapsulation's");
        }
        Ok(())
    }
}

/// A lookup over a fixed list of seeds (unit tests).
pub fn lookup_in(seeds: Vec<[u8; 64]>) -> SeedLookup {
    Arc::new(move |ek| {
        seeds.iter().find_map(|s| {
            let seed = KemSeed::from_bytes(s);
            (KemDecapsKey::from_seed(&seed).encaps_key().to_bytes() == ek).then_some(seed)
        })
    })
}
