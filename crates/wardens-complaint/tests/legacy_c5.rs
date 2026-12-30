//! Earlier elections' complaints (`tests/fixtures/c5-seed.*`, a seed claim proved at `0xC5`
//! under P16 with 45 queries before the P32x4 complaint profile): only an election whose suite
//! names `0xC5` takes them, and no prover makes one.

use wardens_ballot::params::{LEGACY_PROOF_SUITES, PROOF_SUITE};
use wardens_complaint::proof::{
    COMPLAINT_PROOF_VERSION, ComplaintError, LEGACY_COMPLAINT_PROOF_VERSIONS,
    verify_complaint_of_suite,
};
use wardens_complaint::{Claim, verify_complaint};

struct Recorded {
    ek: &'static [u8],
    ct: &'static [u8],
    index: u8,
    ctx: [u8; 32],
    claim: Claim,
    proof: &'static [u8],
}

/// `ek || ct || index || ctx || seed`, as recorded.
fn recorded() -> Recorded {
    let public: &'static [u8] = include_bytes!("fixtures/c5-seed.public");
    let (ek, rest) = public.split_at(1184);
    let (ct, rest) = rest.split_at(1088);
    let (&index, rest) = rest.split_first().unwrap();
    let (ctx, seed) = rest.split_at(32);
    Recorded {
        ek,
        ct,
        index,
        ctx: ctx.try_into().unwrap(),
        claim: Claim::Seed(seed.try_into().unwrap()),
        proof: include_bytes!("fixtures/c5-seed.proof"),
    }
}

fn under(suite: [u8; 2], r: &Recorded, claim: &Claim, proof: &[u8]) -> Result<(), ComplaintError> {
    verify_complaint_of_suite(suite, r.ek, r.ct, r.index, &r.ctx, claim, proof)
}

#[test]
fn the_0xc5_fixture_verifies_only_under_a_0xc5_suite() {
    let r = recorded();
    assert_eq!(r.proof[0], LEGACY_COMPLAINT_PROOF_VERSIONS[0]);
    let unsupported = |res: &Result<(), ComplaintError>| {
        matches!(res, Err(ComplaintError::Wire("unsupported version")))
    };
    for suite in LEGACY_PROOF_SUITES {
        let res = under(suite, &r, &r.claim, r.proof);
        match suite[1] {
            0xC5 => res.unwrap(),
            _ => assert!(unsupported(&res), "{suite:02x?}: {res:?}"),
        }
    }
    let current = verify_complaint(r.ek, r.ct, r.index, &r.ctx, &r.claim, r.proof);
    assert!(unsupported(&current), "{current:?}");
    assert!(unsupported(&under(PROOF_SUITE, &r, &r.claim, r.proof)));
    let res = under([0xB6, 0xC4], &r, &r.claim, r.proof);
    assert!(
        matches!(res, Err(ComplaintError::Wire("unsupported suite"))),
        "{res:?}"
    );
    let mut tampered = r.proof.to_vec();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 1;
    assert!(under(LEGACY_PROOF_SUITES[1], &r, &r.claim, &tampered).is_err());
    let res = under(LEGACY_PROOF_SUITES[1], &r, &Claim::Malformed, r.proof);
    assert!(res.is_err(), "another claim");
}

/// Relabelled current for a new election, its one-digest caps are refused before any check.
#[test]
fn a_relabelled_0xc5_proof_is_refused() {
    let r = recorded();
    let mut relabelled = r.proof.to_vec();
    relabelled[0] = COMPLAINT_PROOF_VERSION;
    let res = under(PROOF_SUITE, &r, &r.claim, &relabelled);
    let cap = ComplaintError::Wire("a commitment is not the profile's cap");
    assert!(
        matches!(res, Err(ref e) if e.to_string() == cap.to_string()),
        "{res:?}"
    );
}

/// The reverse: a current proof relabelled `0xC5` for a legacy-suite election is refused before
/// any check (its caps against the profile's one digest), as it is by a new election.
#[test]
fn a_relabelled_current_proof_is_refused_by_a_0xc5_election() {
    use wardens_complaint::prove_complaint;
    use wardens_crypto::{KemDecapsKey, KemSeed};
    let r = recorded();
    let seed = KemSeed::from_bytes(&[0x42; 64]);
    assert_eq!(KemDecapsKey::from_seed(&seed).encaps_key().to_bytes(), r.ek);
    let (claim, proof) = prove_complaint(&seed, r.ek, r.ct, r.index, &r.ctx).unwrap();
    assert_eq!(
        (claim.clone(), proof[0]),
        (r.claim.clone(), COMPLAINT_PROOF_VERSION)
    );
    under(PROOF_SUITE, &r, &claim, &proof).unwrap();
    let mut relabelled = proof;
    relabelled[0] = LEGACY_COMPLAINT_PROOF_VERSIONS[0];
    let cap = ComplaintError::Wire("a commitment is not the profile's cap").to_string();
    for suite in LEGACY_PROOF_SUITES.into_iter().filter(|s| s[1] == 0xC5) {
        let res = under(suite, &r, &claim, &relabelled);
        assert!(matches!(res, Err(ref e) if e.to_string() == cap), "{res:?}");
    }
    assert!(under(PROOF_SUITE, &r, &claim, &relabelled).is_err());
}
