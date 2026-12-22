//! The wardens complaint traits (`wardens_protocol::complaint`) over this crate's proof. The
//! callers pass `ek` from the verified key set, `ct` from the complaint blob once it hashes to
//! the logged package's `cd_i`, and ctx from that package; the proof binds them, the index and
//! the claim. `wardens_protocol::complaint` decides what a
//! claim excludes and refuses to publish a seed that opens the commitment.

use std::collections::HashMap;
use std::sync::RwLock;

use wardens_ballot::params::PROOF_SUITE;
use wardens_ballot::validator::policy_of;
use wardens_crypto::{Ciphertext, Digest, KemSeed};
use wardens_protocol::ElectionId;
use wardens_protocol::complaint::{self, ComplaintClaim, ComplaintError};
use wardens_protocol::params::ElectionParams;

use crate::proof::{
    Claim, LEGACY_COMPLAINT_PROOF_VERSIONS, prove_complaint, verify_complaint,
    verify_complaint_of_suite,
};

/// Warden side: plug into `WardenConfig::complaint_prover`.
pub struct WardensComplaintProver;

/// Hub and warden side, current complaints only: plug into `HubConfig::complaint_verifier`,
/// `WardenConfig::complaint_verifier` and the SDK's checks of a running election.
pub struct WardensComplaintVerifier;

/// Auditor side (SDK verifier, WASM, CLI): each election's complaints under the suite its policy
/// names (`bind_policy`), so an earlier election's `0xC5` or `0xC7` complaints verify; with no
/// bound policy such a complaint gets `NeedsPolicy` (no verdict) and any other the current suite.
#[derive(Default)]
pub struct AuditingComplaintVerifier {
    /// Election id to its signed `ballot_rules` and the suite they name.
    suites: RwLock<HashMap<ElectionId, (Digest, [u8; 2])>>,
}

impl AuditingComplaintVerifier {
    pub fn new() -> Self {
        Self::default()
    }

    /// The suite whose complaints `params`' election takes: its bound policy's, else current.
    pub fn suite_of(&self, params: &ElectionParams) -> [u8; 2] {
        self.bound_suite(params).unwrap_or(PROOF_SUITE)
    }

    fn bound_suite(&self, params: &ElectionParams) -> Option<[u8; 2]> {
        let suites = self.suites.read().unwrap_or_else(|e| e.into_inner());
        match suites.get(&params.election_id) {
            Some((rules, suite)) if *rules == params.ballot_rules => Some(*suite),
            _ => None,
        }
    }
}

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
        verify_complaint(ek, ct.as_bytes(), index, ctx, &from_wardens(claim), proof)
            .map_err(to_protocol)
    }
}

impl complaint::ComplaintVerifier for AuditingComplaintVerifier {
    /// The policy must decode and carry `params` (`policy_of`), whose `ballot_rules` then fix
    /// its suite: a hub cannot pick another one.
    fn bind_policy(&self, params: &ElectionParams, policy: &[u8]) -> Result<(), ComplaintError> {
        let policy = policy_of(params, policy)
            .map_err(|e| ComplaintError::Invalid(format!("policy: {e}")))?;
        let mut suites = self.suites.write().unwrap_or_else(|e| e.into_inner());
        suites.insert(params.election_id, (params.ballot_rules, policy.suite()));
        Ok(())
    }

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
        let suite = match self.bound_suite(params) {
            Some(suite) => suite,
            // Only a policy can admit an earlier version: no verdict without one.
            None if proof
                .first()
                .is_some_and(|v| LEGACY_COMPLAINT_PROOF_VERSIONS.contains(v)) =>
            {
                return Err(ComplaintError::NeedsPolicy);
            }
            None => PROOF_SUITE,
        };
        let claim = from_wardens(claim);
        verify_complaint_of_suite(suite, ek, ct.as_bytes(), index, ctx, &claim, proof)
            .map_err(to_protocol)
    }
}

fn to_protocol(e: crate::proof::ComplaintError) -> ComplaintError {
    match e {
        crate::proof::ComplaintError::Panic | crate::proof::ComplaintError::Config(_) => {
            ComplaintError::Internal(e.to_string())
        }
        e => ComplaintError::Invalid(e.to_string()),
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

    use wardens_ballot::params::{LEGACY_PROOF_SUITES, StarkElectionParams, rules_digest_for};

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

    /// The recorded `0xC6` and `0xC7` complaints of the same seed claim
    /// (`tests/fixtures/c6-seed.proof`, `c7-seed.proof`).
    fn c6_proof() -> &'static [u8] {
        include_bytes!("../tests/fixtures/c6-seed.proof")
    }

    fn c7_proof() -> &'static [u8] {
        include_bytes!("../tests/fixtures/c7-seed.proof")
    }

    /// The recorded `0xC5` complaint (`tests/fixtures/c5-seed.*`).
    fn c5() -> (
        &'static [u8],
        Ciphertext,
        u8,
        Digest,
        ComplaintClaim,
        &'static [u8],
    ) {
        let public: &[u8] = include_bytes!("../tests/fixtures/c5-seed.public");
        let proof: &[u8] = include_bytes!("../tests/fixtures/c5-seed.proof");
        let (ek, rest) = public.split_at(1184);
        let (ct, rest) = rest.split_at(1088);
        let (&index, rest) = rest.split_first().unwrap();
        let (ctx, seed) = rest.split_at(32);
        let claim = ComplaintClaim::Seed(seed.try_into().unwrap());
        let ct = Ciphertext::from_slice(ct).unwrap();
        (ek, ct, index, ctx.try_into().unwrap(), claim, proof)
    }

    /// An election policy (ν = 3) whose signed `ballot_rules` name `suite`.
    fn policy_under(suite: [u8; 2]) -> StarkElectionParams {
        use wardens_ballot::mode::BallotMode;
        let mode = BallotMode {
            num_fields: 2,
            min_value: 0,
            max_value: 3,
            unique_values: false,
            cost_exponent: 1,
            max_value_sum: 6,
            min_value_sum: 0,
            cost_from_weight: false,
            weighted: false,
        };
        let f = wardens_ballot::testing::fixture(3, 2, mode, 100, 4, 5);
        let p = &f.policy;
        let mut w = p.wardens.clone();
        w.ballot_rules = rules_digest_for(suite, &p.mode, p.max_weight, p.packing());
        let p = StarkElectionParams::new(w, p.mode, p.max_weight).unwrap();
        assert_eq!(p.suite(), suite);
        p
    }

    /// The auditor takes a complaint only in an election whose bound policy names its version, so
    /// neither a prover nor the hub moves an election to another complaint profile; unbound, a
    /// legacy complaint gets no verdict. The hub's verifier takes the current version only.
    #[test]
    fn the_auditor_takes_each_complaint_only_under_its_suite() {
        let (ek, ct, index, ctx, claim, c5_proof) = c5();
        let refused = |r: Result<(), ComplaintError>| matches!(r, Err(ComplaintError::Invalid(_)));
        let needs = |r: Result<(), ComplaintError>| matches!(r, Err(ComplaintError::NeedsPolicy));
        let proofs = [(0xC5, c5_proof), (0xC6, c6_proof()), (0xC7, c7_proof())];
        let current = policy_under(PROOF_SUITE);
        let a = AuditingComplaintVerifier::new();
        let check = |a: &AuditingComplaintVerifier, p: &ElectionParams, proof: &[u8]| {
            a.verify(p, index, ek, &ct, &ctx, &claim, proof)
        };
        for (v, proof) in proofs {
            let res = check(&a, &current.wardens, proof);
            match v {
                0xC6 => res.unwrap(),
                _ => assert!(needs(res), "unbound {v:02x}"),
            }
        }
        a.bind_policy(&current.wardens, &current.encode()).unwrap();
        assert_eq!(a.suite_of(&current.wardens), PROOF_SUITE);
        for suite in [PROOF_SUITE].into_iter().chain(LEGACY_PROOF_SUITES) {
            let policy = policy_under(suite);
            let p = &policy.wardens;
            for (v, proof) in proofs.into_iter().filter(|&(v, _)| v != 0xC6) {
                let res = WardensComplaintVerifier.verify(p, index, ek, &ct, &ctx, &claim, proof);
                assert!(refused(res), "{suite:02x?}: {v:02x} by the hub's verifier");
            }
            if suite != PROOF_SUITE {
                assert!(needs(check(&a, p, c5_proof)), "{suite:02x?} unbound");
                // Another election's policy does not bind these params.
                assert!(a.bind_policy(p, &current.encode()).is_err());
                assert!(needs(check(&a, p, c5_proof)), "{suite:02x?} foreign policy");
            }
            a.bind_policy(p, &policy.encode()).unwrap();
            assert_eq!(a.suite_of(p), suite);
            for (v, proof) in proofs {
                let res = check(&a, p, proof);
                if v == suite[1] {
                    res.unwrap_or_else(|e| panic!("{suite:02x?}: {v:02x}: {e}"));
                } else {
                    assert!(refused(res), "{suite:02x?}: a {v:02x} complaint");
                }
            }
            // The same election id with other signed rules is unbound.
            if suite != PROOF_SUITE {
                let mut other = p.clone();
                other.ballot_rules = current.wardens.ballot_rules;
                assert!(
                    needs(check(&a, &other, c7_proof())),
                    "{suite:02x?} other rules"
                );
            }
        }

        let (seed, ek) = key(0x11);
        let (ct, _) = KemDecapsKey::from_seed(&seed)
            .encaps_key()
            .encaps(&mut StdRng::seed_from_u64(5));
        let p = &current.wardens;
        let (claim, proof) = WardensComplaintProver
            .prove(p, INDEX, &seed, &ek, &ct, &CTX)
            .unwrap();
        assert_eq!(proof[0], crate::proof::COMPLAINT_PROOF_VERSION);
        WardensComplaintVerifier
            .verify(p, INDEX, &ek, &ct, &CTX, &claim, &proof)
            .unwrap();
        a.verify(p, INDEX, &ek, &ct, &CTX, &claim, &proof).unwrap();
        for suite in LEGACY_PROOF_SUITES {
            let legacy = policy_under(suite);
            a.bind_policy(&legacy.wardens, &legacy.encode()).unwrap();
            let res = a.verify(&legacy.wardens, INDEX, &ek, &ct, &CTX, &claim, &proof);
            match suite[1] {
                0xC6 => res.unwrap(),
                _ => assert!(
                    refused(res),
                    "a current complaint in a {suite:02x?} election"
                ),
            }
        }
    }

    /// Through `wardens_protocol::complaint`, an unbound `0xC5` complaint is no verdict on the
    /// listing (`ComplaintNeedsPolicy`), not a bad complaint.
    #[test]
    fn an_unbound_0xc5_listing_needs_the_policy() {
        let (ek, ct, index, _, claim, proof) = c5();
        let p = params();
        let m = Matrix::for_election(&p.election_id).unwrap();
        let pkg = package(&p, &m, 1, &ct, &[9; 32]);
        let blob = encode_complaint(&claim, &ct, proof);
        let entry = complaint::ReadyEntry {
            digest: pkg.digest(),
            proof_digest: complaint::complaint_digest(&blob),
        };
        let a = AuditingComplaintVerifier::new();
        let res = complaint::check_entry(&p, &m, index, &entry, ek, &pkg, &blob, Some(&a));
        assert!(
            matches!(
                res,
                Err(wardens_protocol::error::TallyError::ComplaintNeedsPolicy { index: 3, .. })
            ),
            "{res:?}"
        );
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
