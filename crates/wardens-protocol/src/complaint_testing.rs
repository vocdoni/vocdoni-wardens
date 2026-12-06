//! Test-only complaint pair (feature `test-complaints`). The "proof" is a tag over the
//! statement and proves nothing by itself; the verifier is sound because it decapsulates with
//! the warden's seed, found through a test-only lookup, and accepts only a package that really
//! does not open. A lying warden's tag over an honest package is therefore refused.
use std::sync::Arc;

use wardens_crypto::{Ciphertext, Digest, KemDecapsKey, KemSeed, h, warden_stream};

use crate::complaint::{ComplaintError, ComplaintProver, ComplaintVerifier};
use crate::params::ElectionParams;

/// The seed whose encapsulation key is `ek`, if the test knows it.
pub type SeedLookup = Arc<dyn Fn(&[u8]) -> Option<KemSeed> + Send + Sync>;

/// The tag [`TagComplaintProver`] returns for a statement.
pub fn complaint_tag(index: u8, ek: &[u8], ct: &Ciphertext, ctx: &Digest, hi: &Digest) -> Vec<u8> {
    h("test-complaint", &[&[index], ek, ct.as_bytes(), ctx, hi]).to_vec()
}

/// Proves every statement it is given, true or not (the verifier decides).
pub struct TagComplaintProver;

impl ComplaintProver for TagComplaintProver {
    fn prove(
        &self,
        _params: &ElectionParams,
        index: u8,
        _seed: &KemSeed,
        ek: &[u8],
        ct: &Ciphertext,
        ctx: &Digest,
        hi: &Digest,
    ) -> Result<Vec<u8>, ComplaintError> {
        Ok(complaint_tag(index, ek, ct, ctx, hi))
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
        params: &ElectionParams,
        index: u8,
        ek: &[u8],
        ct: &Ciphertext,
        ctx: &Digest,
        hi: &Digest,
        proof: &[u8],
    ) -> Result<(), ComplaintError> {
        let bad = |why: &str| Err(ComplaintError::Invalid(why.into()));
        if proof != complaint_tag(index, ek, ct, ctx, hi).as_slice() {
            return bad("not a proof of this statement");
        }
        let Some(seed) = (self.seeds)(ek) else {
            return bad("unknown encapsulation key");
        };
        let dk = KemDecapsKey::from_seed(&seed);
        if dk.encaps_key().to_bytes() != ek {
            return bad("seed is not for this key");
        }
        let (got, _) = warden_stream(&dk.decaps(ct), ctx, index, usize::from(params.num_fields));
        if got == *hi {
            return bad("the package opens: false complaint");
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
