//! Earlier elections' P32x4 complaints (`tests/fixtures/c6-seed.proof`, the seed claim of
//! `c5-seed.public` proved at `0xC6` before the `0xC7` complaint): only an election whose suite
//! names `0xC6` takes them, and no prover makes one.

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

/// `ek || ct || index || ctx || seed` of `c5-seed.public`, and the `0xC6` proof.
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
        proof: include_bytes!("fixtures/c6-seed.proof"),
    }
}

fn under(suite: [u8; 2], r: &Recorded, claim: &Claim, proof: &[u8]) -> Result<(), ComplaintError> {
    verify_complaint_of_suite(suite, r.ek, r.ct, r.index, &r.ctx, claim, proof)
}

fn unsupported(res: &Result<(), ComplaintError>) -> bool {
    matches!(res, Err(ComplaintError::Wire("unsupported version")))
}

#[test]
fn the_0xc6_fixture_verifies_only_under_a_0xc6_suite() {
    let r = recorded();
    assert_eq!(r.proof[0], LEGACY_COMPLAINT_PROOF_VERSIONS[1]);
    for suite in LEGACY_PROOF_SUITES {
        let res = under(suite, &r, &r.claim, r.proof);
        match suite[1] {
            0xC6 => res.unwrap(),
            _ => assert!(unsupported(&res), "{suite:02x?}: {res:?}"),
        }
    }
    let current = verify_complaint(r.ek, r.ct, r.index, &r.ctx, &r.claim, r.proof);
    assert!(unsupported(&current), "{current:?}");
    assert!(unsupported(&under(PROOF_SUITE, &r, &r.claim, r.proof)));
    let mut tampered = r.proof.to_vec();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 1;
    assert!(under(LEGACY_PROOF_SUITES[2], &r, &r.claim, &tampered).is_err());
    let res = under(LEGACY_PROOF_SUITES[2], &r, &Claim::Malformed, r.proof);
    assert!(res.is_err(), "another claim");
}

/// Relabelled current for a new election, the proof is refused: the version is bound in the
/// statement digest, so a profile that agrees is not enough.
#[test]
fn a_relabelled_0xc6_proof_is_refused_by_a_new_election() {
    let r = recorded();
    let mut relabelled = r.proof.to_vec();
    relabelled[0] = COMPLAINT_PROOF_VERSION;
    assert!(under(PROOF_SUITE, &r, &r.claim, &relabelled).is_err());
    let current = verify_complaint(r.ek, r.ct, r.index, &r.ctx, &r.claim, &relabelled);
    assert!(current.is_err(), "{current:?}");
}
