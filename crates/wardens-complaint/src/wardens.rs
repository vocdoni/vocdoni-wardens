//! The wardens complaint traits (`wardens_protocol::complaint`) over this crate's proof. The
//! callers pass `ek` from the verified key set, `ct` from the complaint blob once it hashes to
//! the logged package's `cd_i`, and ctx from that package; the proof binds them, the index and
//! the claim. `wardens_protocol::complaint` decides what a
//! claim excludes and refuses to publish a seed that opens the commitment.

use wardens_crypto::{Ciphertext, Digest, KemSeed};
use wardens_protocol::complaint::{self, ComplaintClaim, ComplaintError};
use wardens_protocol::params::ElectionParams;

use crate::proof::{Claim, prove_complaint, verify_complaint};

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

fn to_wardens(c: Claim) -> ComplaintClaim {
    match c {
        Claim::Seed(s) => ComplaintClaim::Seed(s),
        Claim::Malformed => ComplaintClaim::Malformed,
    }
}

fn from_wardens(c: &ComplaintClaim) -> Claim {
    match c {
        ComplaintClaim::Seed(s) => Claim::Seed(*s),
        ComplaintClaim::Malformed => Claim::Malformed,
    }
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
    ) -> Result<(ComplaintClaim, Vec<u8>), ComplaintError> {
        in_committee(params, index).map_err(ComplaintError::Prover)?;
        let (claim, proof) = prove_complaint(seed, ek, ct.as_bytes(), index, ctx)
            .map_err(|e| ComplaintError::Prover(e.to_string()))?;
        Ok((to_wardens(claim), proof))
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
        claim: &ComplaintClaim,
        proof: &[u8],
    ) -> Result<(), ComplaintError> {
        in_committee(params, index).map_err(ComplaintError::Invalid)?;
        verify_complaint(ek, ct.as_bytes(), index, ctx, &from_wardens(claim), proof).map_err(|e| {
            match e {
                crate::proof::ComplaintError::Panic | crate::proof::ComplaintError::Config(_) => {
                    ComplaintError::Internal(e.to_string())
                }
                e => ComplaintError::Invalid(e.to_string()),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use wardens_crypto::lattice::{Commitment, Matrix, commit, expand_r, opens};
    use wardens_crypto::{Fp, KemDecapsKey, ballot_ctx, lattice_seed};
    use wardens_protocol::complaint::{
        ComplaintProver as _, ComplaintVerifier as _, decode_complaint, encode_complaint,
    };
    use wardens_protocol::package::Package;
    use wardens_protocol::params::{Eligibility, FLAG_VERIFIED, PARAMS_VERSION};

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
            eligibility: Eligibility::Census {
                root: [0; 32],
                size: 4,
            },
            ballot_rules: [0; 32],
            committee: vec![],
        }
    }

    fn key(b: u8) -> (KemSeed, Vec<u8>) {
        let seed = KemSeed::from_bytes(&[b; 64]);
        let ek = KemDecapsKey::from_seed(&seed).encaps_key().to_bytes();
        (seed, ek)
    }

    /// 1088 bytes that are not a valid encryption: Decaps rejects them implicitly.
    fn garbage_ct() -> Ciphertext {
        let bytes: Vec<u8> = (0..wardens_crypto::CT_LEN)
            .map(|i| (i * 131 + 7) as u8)
            .collect();
        Ciphertext::from_slice(&bytes).unwrap()
    }

    /// Voter `voter`'s package whose slot `INDEX` holds `ct` and a commitment with the opening
    /// of `seed`; the other slots repeat it.
    fn package(
        p: &ElectionParams,
        m: &Matrix,
        voter: u8,
        ct: &Ciphertext,
        seed: &[u8; 32],
    ) -> Package {
        let c: Commitment = commit(m, &[Fp::from_u64_reduced(1)], &expand_r(seed)).unwrap();
        Package {
            election_id: p.election_id,
            voter_id: [voter; 32],
            nonce: [0x0A; 32],
            weight: 1,
            cast_at: p.start,
            cds: vec![wardens_protocol::package::kem_ct_digest(ct); usize::from(p.nu)],
            commitments: vec![c; usize::from(p.nu)],
        }
    }

    fn ctx_of(pkg: &Package) -> Digest {
        ballot_ctx(&pkg.election_id, &pkg.voter_id, &pkg.nonce)
    }

    /// Seed and malformed claims through the traits; every other public input refuses the proof.
    #[test]
    fn adapter_proves_and_verifies_through_the_wardens_traits() {
        let p = params();
        let (seed, ek) = key(0x11);
        let ekey = KemDecapsKey::from_seed(&seed).encaps_key();
        let mut rng = StdRng::seed_from_u64(7);
        let (ct, k) = ekey.encaps(&mut rng);
        let (other_ct, _) = ekey.encaps(&mut rng);

        let refused = |r: Result<(ComplaintClaim, Vec<u8>), ComplaintError>, why: &str| match r {
            Err(ComplaintError::Prover(e)) => e.contains(why),
            _ => false,
        };
        let pv = WardensComplaintProver;
        assert!(
            refused(pv.prove(&p, 0, &seed, &ek, &ct, &CTX), "outside"),
            "index 0"
        );
        assert!(
            refused(pv.prove(&p, 6, &seed, &ek, &ct, &CTX), "outside"),
            "index > nu"
        );
        let (_, other_ek) = key(0x22);
        let other = pv.prove(&p, INDEX, &seed, &other_ek, &ct, &CTX);
        assert!(refused(other, "given one"), "another warden's key");

        let (claim, proof) = pv
            .prove(&p, INDEX, &seed, &ek, &ct, &CTX)
            .expect("seed claim");
        assert_eq!(claim, ComplaintClaim::Seed(*lattice_seed(&k, &CTX, INDEX)));
        let check = |p: &ElectionParams,
                     i: u8,
                     ek: &[u8],
                     ct: &Ciphertext,
                     ctx: &Digest,
                     claim: &ComplaintClaim,
                     proof: &[u8]| {
            WardensComplaintVerifier.verify(p, i, ek, ct, ctx, claim, proof)
        };
        check(&p, INDEX, &ek, &ct, &CTX, &claim, &proof).expect("valid seed claim");

        let bad = |r: Result<(), ComplaintError>| matches!(r, Err(ComplaintError::Invalid(_)));
        let mut flipped = proof.clone();
        flipped[proof.len() / 2] ^= 1;
        let mut small = p.clone();
        small.nu = 1;
        let mal = ComplaintClaim::Malformed;
        for (what, r) in [
            (
                "another index",
                check(&p, 3, &ek, &ct, &CTX, &claim, &proof),
            ),
            (
                "index > nu",
                check(&small, INDEX, &ek, &ct, &CTX, &claim, &proof),
            ),
            (
                "another ek",
                check(&p, INDEX, &other_ek, &ct, &CTX, &claim, &proof),
            ),
            (
                "another ct",
                check(&p, INDEX, &ek, &other_ct, &CTX, &claim, &proof),
            ),
            (
                "another ctx",
                check(&p, INDEX, &ek, &ct, &[0xC8; 32], &claim, &proof),
            ),
            ("malformed", check(&p, INDEX, &ek, &ct, &CTX, &mal, &proof)),
            (
                "bit flip",
                check(&p, INDEX, &ek, &ct, &CTX, &claim, &flipped),
            ),
            ("empty", check(&p, INDEX, &ek, &ct, &CTX, &claim, &[])),
        ] {
            assert!(bad(r), "{what}");
        }

        let (claim, proof) = pv
            .prove(&p, INDEX, &seed, &ek, &garbage_ct(), &CTX)
            .unwrap();
        assert_eq!(claim, ComplaintClaim::Malformed);
        check(&p, INDEX, &ek, &garbage_ct(), &CTX, &claim, &proof).expect("malformed claim");
        let as_seed = ComplaintClaim::Seed([0; 32]);
        assert!(bad(check(
            &p,
            INDEX,
            &ek,
            &garbage_ct(),
            &CTX,
            &as_seed,
            &proof
        )));
    }

    /// An honest ballot: the raw seed proof verifies, but the seed opens the commitment, so the
    /// protocol wrapper refuses to publish it and the complaint verifier refuses to exclude.
    #[test]
    fn honest_ballot_seed_claim_verifies_but_opens() {
        let p = params();
        let m = Matrix::for_election(&p.election_id).unwrap();
        let (seed, ek) = key(0x11);
        let (ct, k) = KemDecapsKey::from_seed(&seed)
            .encaps_key()
            .encaps(&mut StdRng::seed_from_u64(3));
        let probe = package(&p, &m, 1, &ct, &[0; 32]);
        let honest = lattice_seed(&k, &ctx_of(&probe), INDEX);
        let pkg = package(&p, &m, 1, &ct, &honest);
        let ctx = ctx_of(&pkg);

        let (claim, proof) = WardensComplaintProver
            .prove(&p, INDEX, &seed, &ek, &ct, &ctx)
            .unwrap();
        assert_eq!(claim, ComplaintClaim::Seed(*honest));
        WardensComplaintVerifier
            .verify(&p, INDEX, &ek, &ct, &ctx, &claim, &proof)
            .expect("the raw proof verifies");
        assert!(opens(
            &m,
            &honest,
            &pkg.commitments[usize::from(INDEX) - 1].t0
        ));

        let published = complaint::prove_complaint(
            &WardensComplaintProver,
            &p,
            &m,
            INDEX,
            &seed,
            &ek,
            &pkg,
            &ct,
        );
        assert_eq!(published, Err(ComplaintError::Opens));
        let blob = encode_complaint(&claim, &ct, &proof);
        let v = complaint::verify_complaint(
            Some(&WardensComplaintVerifier),
            &p,
            &m,
            INDEX,
            &ek,
            &pkg,
            &blob,
        );
        assert_eq!(v, Err(ComplaintError::Opens));
    }

    /// A ciphertext that Decaps rejects implicitly, committed under the seed of its fallback key:
    /// that seed opens `t0`, so the wrapper refuses before proving. The malformed proof of the
    /// same statement still excludes the package on its own, with no fallback key or seed in it.
    #[test]
    fn malformed_fallback_opening_is_refused_before_proving() {
        let p = params();
        let m = Matrix::for_election(&p.election_id).unwrap();
        let (seed, ek) = key(0x11);
        let ct = garbage_ct();
        let fallback = KemDecapsKey::from_seed(&seed).decaps(&ct);
        let probe = package(&p, &m, 1, &ct, &[0; 32]);
        let fallback_seed = lattice_seed(&fallback, &ctx_of(&probe), INDEX);
        let pkg = package(&p, &m, 1, &ct, &fallback_seed);
        assert!(opens(
            &m,
            &fallback_seed,
            &pkg.commitments[usize::from(INDEX) - 1].t0
        ));

        let counting = CountingProver::default();
        let r = complaint::prove_complaint(&counting, &p, &m, INDEX, &seed, &ek, &pkg, &ct);
        assert_eq!(r, Err(ComplaintError::Opens));
        assert_eq!(counting.calls.load(Ordering::SeqCst), 0, "no proof spent");

        // The probe's commitment does not open under the fallback seed: its malformed complaint
        // is the proof of the same statement (ctx ignores the commitment).
        let blob = complaint::prove_complaint(
            &WardensComplaintProver,
            &p,
            &m,
            INDEX,
            &seed,
            &ek,
            &probe,
            &ct,
        )
        .expect("a malformed complaint");
        let (claim, blob_ct, _) = decode_complaint(&blob).unwrap();
        assert_eq!(blob_ct, ct);
        assert_eq!(claim, ComplaintClaim::Malformed);
        for secret in [&fallback_seed[..], fallback.as_bytes()] {
            assert!(!blob.windows(16).any(|w| w == &secret[..16]));
        }
        complaint::verify_complaint(
            Some(&WardensComplaintVerifier),
            &p,
            &m,
            INDEX,
            &ek,
            &pkg,
            &blob,
        )
        .expect("excludes on its own");
        // The same proof as a seed claim of the fallback seed: it opens, and the proof is not one.
        let as_seed = encode_complaint(
            &ComplaintClaim::Seed(*fallback_seed),
            &ct,
            &blob[1 + wardens_crypto::CT_LEN..],
        );
        let v = complaint::verify_complaint(
            Some(&WardensComplaintVerifier),
            &p,
            &m,
            INDEX,
            &ek,
            &pkg,
            &as_seed,
        );
        assert_eq!(v, Err(ComplaintError::Opens));
    }

    /// Stands in for the STARK prover: returns a fixed claim and counts its calls.
    #[derive(Default)]
    struct CountingProver {
        claim: Option<ComplaintClaim>,
        calls: AtomicUsize,
    }

    impl complaint::ComplaintProver for CountingProver {
        fn prove(
            &self,
            _: &ElectionParams,
            index: u8,
            seed: &KemSeed,
            _: &[u8],
            ct: &Ciphertext,
            ctx: &Digest,
        ) -> Result<(ComplaintClaim, Vec<u8>), ComplaintError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let own = lattice_seed(&KemDecapsKey::from_seed(seed).decaps(ct), ctx, index);
            let claim = self.claim.clone().unwrap_or(ComplaintClaim::Seed(*own));
            Ok((claim, vec![1]))
        }
    }

    /// The wrapper publishes a seed claim only if it is the warden's own decapsulation: the same
    /// package gives a blob for the own seed and a refusal for any other seed.
    #[test]
    fn wrapper_refuses_a_seed_that_is_not_the_wardens_decapsulation() {
        let p = params();
        let m = Matrix::for_election(&p.election_id).unwrap();
        let (seed, ek) = key(0x11);
        let (ct, _) = KemDecapsKey::from_seed(&seed)
            .encaps_key()
            .encaps(&mut StdRng::seed_from_u64(9));
        let pkg = package(&p, &m, 1, &ct, &[0; 32]);

        let own = CountingProver::default();
        let blob = complaint::prove_complaint(&own, &p, &m, INDEX, &seed, &ek, &pkg, &ct)
            .expect("the own seed is published");
        assert!(matches!(
            decode_complaint(&blob),
            Ok((ComplaintClaim::Seed(_), _, _))
        ));

        let lying = CountingProver {
            claim: Some(ComplaintClaim::Seed([0x55; 32])),
            ..Default::default()
        };
        let r = complaint::prove_complaint(&lying, &p, &m, INDEX, &seed, &ek, &pkg, &ct);
        assert!(matches!(&r, Err(ComplaintError::Prover(e)) if e.contains("not the warden's")));
        assert_eq!(lying.calls.load(Ordering::SeqCst), 1);
    }

    /// Voter B copies voter A's ciphertext and commitment: B's complaint is upheld with a seed
    /// (B's ctx) other than A's, revealing neither A's key nor A's seed, and A's ballot opens.
    #[test]
    fn copied_ciphertext_seed_differs_from_the_victims() {
        let p = params();
        let m = Matrix::for_election(&p.election_id).unwrap();
        let (seed, ek) = key(0x11);
        let (ct, k) = KemDecapsKey::from_seed(&seed)
            .encaps_key()
            .encaps(&mut StdRng::seed_from_u64(5));
        let probe = package(&p, &m, 1, &ct, &[0; 32]);
        let victim_seed = lattice_seed(&k, &ctx_of(&probe), INDEX);
        let victim = package(&p, &m, 1, &ct, &victim_seed);
        let copy = Package {
            voter_id: [2; 32],
            ..victim.clone()
        };

        let blob = complaint::prove_complaint(
            &WardensComplaintProver,
            &p,
            &m,
            INDEX,
            &seed,
            &ek,
            &copy,
            &ct,
        )
        .expect("the copy has a complaint");
        let (claim, blob_ct, _) = decode_complaint(&blob).unwrap();
        // The complaint publishes the copied ciphertext, which is the victim's.
        assert_eq!(blob_ct, ct);
        let copy_seed = lattice_seed(&k, &ctx_of(&copy), INDEX);
        assert_eq!(claim, ComplaintClaim::Seed(*copy_seed));
        assert_ne!(*copy_seed, *victim_seed);
        for secret in [&victim_seed[..], k.as_bytes()] {
            assert!(!blob.windows(16).any(|w| w == &secret[..16]));
        }
        complaint::verify_complaint(
            Some(&WardensComplaintVerifier),
            &p,
            &m,
            INDEX,
            &ek,
            &copy,
            &blob,
        )
        .expect("upheld");
        let replayed = complaint::verify_complaint(
            Some(&WardensComplaintVerifier),
            &p,
            &m,
            INDEX,
            &ek,
            &victim,
            &blob,
        );
        assert!(replayed.is_err(), "replayed against the victim's package");
        let victim_complaint = complaint::prove_complaint(
            &WardensComplaintProver,
            &p,
            &m,
            INDEX,
            &seed,
            &ek,
            &victim,
            &ct,
        );
        assert_eq!(
            victim_complaint,
            Err(ComplaintError::Opens),
            "the victim's ballot opens"
        );
    }
}
