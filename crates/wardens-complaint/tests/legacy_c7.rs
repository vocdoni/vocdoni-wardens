//! Earlier elections' P64x4 complaints (`tests/fixtures/c7-seed.proof`, the seed claim of
//! `c5-seed.public` at `0xC7`): only a `0xC7` suite takes them, no prover makes one, and the same
//! claim at `0xC6` (`c6-seed.proof`) counts in the current suite and `0xB6 0xC6` only.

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
    c6: &'static [u8],
    c7: &'static [u8],
}

/// `ek || ct || index || ctx || seed` of `c5-seed.public`, and its `0xC6` and `0xC7` proofs.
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
        c6: include_bytes!("fixtures/c6-seed.proof"),
        c7: include_bytes!("fixtures/c7-seed.proof"),
    }
}

fn under(suite: [u8; 2], r: &Recorded, claim: &Claim, proof: &[u8]) -> Result<(), ComplaintError> {
    verify_complaint_of_suite(suite, r.ek, r.ct, r.index, &r.ctx, claim, proof)
}

fn unsupported(res: &Result<(), ComplaintError>) -> bool {
    matches!(res, Err(ComplaintError::Wire("unsupported version")))
}

#[test]
fn the_0xc7_fixture_verifies_only_under_a_0xc7_suite() {
    let r = recorded();
    assert_eq!(r.c7[0], LEGACY_COMPLAINT_PROOF_VERSIONS[1]);
    for suite in LEGACY_PROOF_SUITES {
        let res = under(suite, &r, &r.claim, r.c7);
        match suite[1] {
            0xC7 => res.unwrap(),
            _ => assert!(unsupported(&res), "{suite:02x?}: {res:?}"),
        }
    }
    let current = verify_complaint(r.ek, r.ct, r.index, &r.ctx, &r.claim, r.c7);
    assert!(unsupported(&current), "{current:?}");
    assert!(unsupported(&under(PROOF_SUITE, &r, &r.claim, r.c7)));
    let mut tampered = r.c7.to_vec();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 1;
    assert!(under(LEGACY_PROOF_SUITES[3], &r, &r.claim, &tampered).is_err());
    let res = under(LEGACY_PROOF_SUITES[3], &r, &Claim::Malformed, r.c7);
    assert!(res.is_err(), "another claim");
}

/// The `0xC6` fixture verifies under every suite naming `0xC6`, the current one included, and
/// nowhere else.
#[test]
fn the_0xc6_fixture_verifies_under_every_0xc6_suite() {
    let r = recorded();
    assert_eq!(r.c6[0], COMPLAINT_PROOF_VERSION);
    verify_complaint(r.ek, r.ct, r.index, &r.ctx, &r.claim, r.c6).unwrap();
    for suite in [PROOF_SUITE].into_iter().chain(LEGACY_PROOF_SUITES) {
        let res = under(suite, &r, &r.claim, r.c6);
        match suite[1] {
            0xC6 => res.unwrap(),
            _ => assert!(unsupported(&res), "{suite:02x?}: {res:?}"),
        }
    }
}

/// Relabelled to the other version, either proof is refused by the other suite's election: the
/// version is bound in the statement digest and fixes the profile, so neither a prover nor a hub
/// moves an election's complaints to the other profile.
#[test]
fn a_relabelled_complaint_is_refused_by_the_other_suite() {
    let r = recorded();
    let mut c7_as_c6 = r.c7.to_vec();
    c7_as_c6[0] = COMPLAINT_PROOF_VERSION;
    assert!(under(PROOF_SUITE, &r, &r.claim, &c7_as_c6).is_err());
    let current = verify_complaint(r.ek, r.ct, r.index, &r.ctx, &r.claim, &c7_as_c6);
    assert!(current.is_err(), "{current:?}");
    let mut c6_as_c7 = r.c6.to_vec();
    c6_as_c7[0] = LEGACY_COMPLAINT_PROOF_VERSIONS[1];
    assert!(under(LEGACY_PROOF_SUITES[3], &r, &r.claim, &c6_as_c7).is_err());
}
