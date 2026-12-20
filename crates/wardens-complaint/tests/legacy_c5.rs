//! Earlier elections' complaints (`tests/fixtures/c5-seed.*`, a seed claim proved at `0xC5`
//! under P16 with 45 queries before the P32x4 complaint profile): only an election whose suite
//! names `0xC5` takes them, and no prover makes one.

use wardens_ballot::params::{LEGACY_PROOF_SUITES, PROOF_SUITE};
use wardens_complaint::proof::{
    COMPLAINT_PROOF_VERSION, ComplaintError, LEGACY_COMPLAINT_PROOF_VERSION,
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
    assert_eq!(r.proof[0], LEGACY_COMPLAINT_PROOF_VERSION);
    for suite in LEGACY_PROOF_SUITES {
        under(suite, &r, &r.claim, r.proof).unwrap();
    }
    let unsupported = |res: &Result<(), ComplaintError>| {
        matches!(res, Err(ComplaintError::Wire("unsupported version")))
    };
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

/// Relabelled `0xC6` for a new election, its one-digest caps are refused before any check.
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
