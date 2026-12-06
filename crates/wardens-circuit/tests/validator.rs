//! `StarkValidator` and the ballot prover (AC2, AC4, AC10b) at L0.

use ballot::mode::BallotMode;
use ballot::testing::fixture;
use circuit::statement::CircuitError;
use circuit::validator::StarkValidator;
use rand::SeedableRng;
use rand::rngs::StdRng;
use wardens_protocol::validator::{BallotValidator, ValidityError};

fn mode(num_fields: u8, weighted: bool, cost_from_weight: bool) -> BallotMode {
    BallotMode {
        num_fields,
        min_value: 0,
        max_value: 15,
        unique_values: false,
        cost_exponent: 1,
        max_value_sum: if cost_from_weight {
            0
        } else {
            15 * u64::from(num_fields)
        },
        min_value_sum: 0,
        cost_from_weight,
        weighted,
    }
}

/// `package_bytes` inverts `parse_package` on packages the builder never emits: random
/// ciphertexts, voter id and nonce, every `e = p − 1` and all-zero commitments.
#[test]
fn package_bytes_inverts_parse_on_unusual_packages() {
    use ballot::public::package_bytes;
    use rand::Rng;
    use wardens_crypto::P;
    use wardens_protocol::package::{HEADER_LEN, PackageLayout, parse_package};

    let f = fixture(3, 2, mode(2, false, false), 100, 4, 7);
    let params = &f.policy.wardens;
    let layout = PackageLayout::new(params);
    let mut rng = StdRng::seed_from_u64(0x5eed_0b01);
    for _ in 0..4 {
        let (mut b, _, _) = f.ballot(0, &[1, 2], 1, &mut rng);
        rng.fill_bytes(&mut b[33..HEADER_LEN]);
        for i in 1..=params.nu {
            rng.fill_bytes(&mut b[layout.ct_range(i).unwrap()]);
            for at in layout.e_range(i).unwrap().step_by(8) {
                b[at..at + 8].copy_from_slice(&(P - 1).to_le_bytes());
            }
            b[layout.h_range(i).unwrap()].fill(0);
        }
        let pkg = parse_package(params, &b).unwrap();
        assert!(pkg.e.iter().all(|e| e.value() == P - 1));
        assert_eq!(package_bytes(&pkg), b);
    }
}

/// A mode with no valid ballot (four distinct values in 0..=2) is refused at registration, so a
/// hub never runs epochs whose dummy ballots cannot be proved.
#[test]
fn a_mode_without_a_valid_ballot_is_not_registered() {
    let m = BallotMode {
        unique_values: true,
        max_value: 2,
        max_value_sum: 100,
        ..mode(4, false, false)
    };
    let f = fixture(3, 2, m, 100, 4, 8);
    let res = StarkValidator::new().register(f.policy.clone());
    assert!(matches!(res, Err(CircuitError::NoValidBallot)), "{res:?}");
}

#[test]
fn unregistered_election_is_rejected() {
    let f = fixture(3, 2, mode(2, false, false), 100, 4, 7);
    let (_, pkg, _) = f.ballot(0, &[1, 2], 1, &mut StdRng::seed_from_u64(1));
    let v = StarkValidator::new();
    for proof in [None, Some(&[1u8][..])] {
        let res = v.check(&f.policy.wardens, &pkg, proof);
        assert!(matches!(res, Err(ValidityError::Invalid(_))), "{res:?}");
    }
}

/// AC2, AC4 and AC10b on a statement of `$tables` instances.
macro_rules! level_suite {
    ($name:ident, $tables:expr) => {
        mod $name {
            use std::panic::{AssertUnwindSafe, catch_unwind};
            use std::sync::{Arc, OnceLock};
            use std::time::Instant;

            use ballot::public::{PV_E, PV_PKG_DIGEST, package_bytes, public_values, words_le};
            use ballot::testing::Fixture;
            use circuit::circuit::{ElectionCircuit, ProveError, VerifyError};
            use circuit::config::ProverConfig;
            use circuit::stark::StarkError;
            use circuit::statement::CircuitError;
            use circuit::voter::build_ballot;
            use circuit::wire::{MAX_PROOF_BYTES, PROOF_VERSION, WireError, decode_proof};
            use circuit::witness::WitnessError;
            use rand::{Rng, RngExt};
            use ballot::handle::handle;
            use ballot::witness::{VoterWitness, decode_witness, encode_witness};
            use wardens_protocol::package::{
                HEADER_LEN, Package, PackageLayout, parse_package, pkg_digest,
            };
            use wardens_protocol::params::ElectionParams;

            use super::*;

            type Edit = fn(&mut ElectionParams);
            const WEIGHT: u64 = 3;
            const VOTES: [u64; 4] = [3, 0, 15, 7];

            struct Election {
                f: Arc<Fixture>,
                v: StarkValidator,
                c: Arc<ElectionCircuit>,
            }

            fn election(nu: u8, theta: u8, mode: BallotMode, seed: u64) -> Election {
                let f = fixture(nu, theta, mode, 1 << 20, 4, seed);
                let v = StarkValidator::new();
                v.register(f.policy.clone()).unwrap();
                let c = v.get(&f.policy.wardens.election_id).unwrap();
                Election { f, v, c }
            }

            struct Ballot {
                bytes: Vec<u8>,
                pkg: Package,
                witness: VoterWitness,
                proof: Vec<u8>,
            }

            impl Election {
                fn ballot(&self, voter: usize, votes: &[u64], weight: u64, seed: u64) -> Ballot {
                    let (bytes, pkg, witness) =
                        self.f
                            .ballot(voter, votes, weight, &mut StdRng::seed_from_u64(seed));
                    let proof = self.prove(&pkg, &witness, voter, weight).unwrap();
                    Ballot {
                        bytes,
                        pkg,
                        witness,
                        proof,
                    }
                }

                fn prove(
                    &self,
                    pkg: &Package,
                    w: &VoterWitness,
                    voter: usize,
                    weight: u64,
                ) -> Result<Vec<u8>, ProveError> {
                    let cred = self.f.credential(voter, weight);
                    let cfg = ProverConfig::from_os().unwrap();
                    self.c.prove(&cfg, pkg, w, &cred)
                }

                fn check(&self, pkg: &Package, proof: Option<&[u8]>) -> Result<(), ValidityError> {
                    self.v.check(&self.f.policy.wardens, pkg, proof)
                }

                /// `b`'s package bytes after `edit`, parsed as the hub parses them; the digest
                /// the verifier recomputes covers exactly these bytes.
                fn reparse(&self, b: &Ballot, edit: impl FnOnce(&mut Vec<u8>)) -> Package {
                    let mut bytes = b.bytes.clone();
                    edit(&mut bytes);
                    let pkg = parse_package(&self.f.policy.wardens, &bytes).unwrap();
                    assert_eq!(package_bytes(&pkg), bytes);
                    pkg
                }

                /// Rejected by the validator, and by the STARK itself rather than a shape check.
                fn assert_unbound(&self, pkg: &Package, proof: &[u8], what: &str) {
                    self.assert_invalid(pkg, Some(proof), what);
                    match self.c.verify(pkg, proof) {
                        Err(VerifyError::Stark(StarkError::Verify(e))) => {
                            assert!(!e.contains("InvalidProofShape"), "{what}: {e}");
                        }
                        res => panic!("{what}: {res:?}"),
                    }
                }

                fn assert_invalid(&self, pkg: &Package, proof: Option<&[u8]>, what: &str) {
                    let res = self.check(pkg, proof);
                    assert!(
                        matches!(res, Err(ValidityError::Invalid(_))),
                        "{what}: {res:?}"
                    );
                }
            }

            /// ν = 5, θ = 3, n = 4 weighted (L = 2), and one honest proof of voter 0, shared.
            fn base() -> &'static (Election, Ballot) {
                static BASE: OnceLock<(Election, Ballot)> = OnceLock::new();
                BASE.get_or_init(|| {
                    let e = election(5, 3, mode(4, true, false), 1);
                    let t = Instant::now();
                    let b = e.ballot(0, &VOTES, WEIGHT, 10);
                    let prove = t.elapsed();
                    let t = Instant::now();
                    e.check(&b.pkg, Some(&b.proof)).unwrap();
                    eprintln!(
                        "{} nu=5 n=4 L=2: prove {prove:?}, verify {:?}, proof {} bytes",
                        stringify!($name),
                        t.elapsed(),
                        b.proof.len()
                    );
                    (e, b)
                })
            }

            #[test]
            fn ac2_honest_ballots_verify() {
                for nu in [3, 5] {
                    for n in [1u8, 4, 8] {
                        for (weighted, cfw) in [(true, false), (false, false), (false, true)] {
                            let e = election(nu, 2, mode(n, weighted, cfw), u64::from(n));
                            let votes: Vec<u64> =
                                (0..u64::from(n)).map(|j| (5 * j + 1) % 16).collect();
                            // cost_from_weight: the weight bounds Σ v_j.
                            let weight = if cfw {
                                votes.iter().sum::<u64>().max(1)
                            } else {
                                7
                            };
                            let b = e.ballot(1, &votes, weight, 100 + u64::from(nu));
                            e.check(&b.pkg, Some(&b.proof))
                                .unwrap_or_else(|err| panic!("nu {nu} n {n} w {weighted} {err}"));
                        }
                    }
                }
            }

            #[test]
            fn ac4_missing_proof() {
                let (e, b) = base();
                e.assert_invalid(&b.pkg, None, "missing proof");
            }

            /// The proof with another handle: voter 0's under another rho, voter 1's, and the
            /// bare voter_id (the v3 identity field).
            #[test]
            fn ac4_proof_of_another_voter() {
                let (e, b) = base();
                let eid = b.pkg.election_id;
                let mut rho = b.witness.handle.rho;
                rho[0] ^= 1;
                for (what, t) in [
                    ("another rho", handle(&eid, &e.f.voter_id(0), &rho)),
                    ("voter 1", handle(&eid, &e.f.voter_id(1), &b.witness.handle.rho)),
                    ("voter_id", e.f.voter_id(0)),
                ] {
                    let mut pkg = b.pkg.clone();
                    pkg.handle = t;
                    e.assert_unbound(&pkg, &b.proof, what);
                }
                // Voter 1's own package carrying voter 0's proof.
                let (_, pkg1, _) =
                    e.f.ballot(1, &VOTES, WEIGHT, &mut StdRng::seed_from_u64(10));
                e.assert_invalid(&pkg1, Some(&b.proof), "package of voter 1");
            }

            #[test]
            fn ac4_proof_for_another_nonce_e_or_h() {
                let (e, b) = base();
                let mut pkg = b.pkg.clone();
                pkg.nonce[31] ^= 1;
                e.assert_invalid(&pkg, Some(&b.proof), "nonce");
                for at in [0, b.pkg.e.len() - 1] {
                    let mut pkg = b.pkg.clone();
                    pkg.e[at] += wardens_crypto::Fp::from_u64_reduced(1);
                    e.assert_invalid(&pkg, Some(&b.proof), &format!("e[{at}]"));
                }
                for at in [0, b.pkg.h.len() - 1] {
                    let mut pkg = b.pkg.clone();
                    pkg.h[at][0] ^= 1;
                    e.assert_invalid(&pkg, Some(&b.proof), &format!("h[{at}]"));
                }
                // Same voter, same votes, another package: a fresh nonce, e and h.
                let (_, other, _) =
                    e.f.ballot(0, &VOTES, WEIGHT, &mut StdRng::seed_from_u64(11));
                e.assert_invalid(&other, Some(&b.proof), "another package of the voter");
            }

            /// The proof binds the package digest, so the ML-KEM ciphertexts no constraint reads:
            /// one flipped ciphertext byte, a flipped nonce byte and two swapped ciphertexts.
            #[test]
            fn ac4_proof_for_another_ciphertext_or_nonce() {
                let (e, b) = base();
                e.check(&e.reparse(b, |_| {}), Some(&b.proof)).unwrap();
                let layout = PackageLayout::new(&e.f.policy.wardens);
                for i in [1, e.f.policy.wardens.nu] {
                    let at = layout.ct_range(i).unwrap().start + 17;
                    let pkg = e.reparse(b, |x| x[at] ^= 1);
                    assert_eq!(
                        (&pkg.e, &pkg.h, pkg.nonce),
                        (&b.pkg.e, &b.pkg.h, b.pkg.nonce)
                    );
                    assert_ne!(pkg.cts, b.pkg.cts);
                    e.assert_unbound(&pkg, &b.proof, &format!("ct_{i} byte"));
                }
                let pkg = e.reparse(b, |x| x[HEADER_LEN - 1] ^= 1);
                assert_ne!(pkg.nonce, b.pkg.nonce);
                e.assert_unbound(&pkg, &b.proof, "nonce byte");
                let (r1, r2) = (layout.ct_range(1).unwrap(), layout.ct_range(2).unwrap());
                let pkg = e.reparse(b, |x| {
                    let first = x[r1.clone()].to_vec();
                    x.copy_within(r2.clone(), r1.start);
                    x[r2].copy_from_slice(&first);
                });
                assert_eq!((&pkg.cts[0], &pkg.cts[1]), (&b.pkg.cts[1], &b.pkg.cts[0]));
                assert_eq!((&pkg.e, &pkg.h), (&b.pkg.e, &b.pkg.h));
                e.assert_unbound(&pkg, &b.proof, "ct_1 and ct_2 swapped");
            }

            /// The public values carry the digest the hub computes over the voter's bytes.
            #[test]
            fn public_values_carry_the_package_digest() {
                let (e, b) = base();
                assert_eq!(package_bytes(&b.pkg), b.bytes);
                let pv = public_values(&e.f.policy, &b.pkg).unwrap();
                assert_eq!(pv[PV_PKG_DIGEST..PV_E], words_le(&pkg_digest(&b.bytes)));
            }

            #[test]
            fn ac4_proof_of_another_election() {
                let (a, b) = base();
                // Election B: same shape, other organizer, wardens and CSP.
                let other = election(5, 3, mode(4, true, false), 2);
                a.v.register(other.f.policy.clone()).unwrap();
                let (_, pkg_b, _) =
                    other
                        .f
                        .ballot(0, &VOTES, WEIGHT, &mut StdRng::seed_from_u64(10));
                let res = a.v.check(&other.f.policy.wardens, &pkg_b, Some(&b.proof));
                assert!(matches!(res, Err(ValidityError::Invalid(_))), "{res:?}");
                // A's package and proof presented under B's params.
                let res = a.v.check(&other.f.policy.wardens, &b.pkg, Some(&b.proof));
                assert!(matches!(res, Err(ValidityError::Invalid(_))), "{res:?}");
                let mut pkg = b.pkg.clone();
                pkg.election_id = other.f.policy.wardens.election_id;
                a.assert_invalid(&pkg, Some(&b.proof), "election id");
            }

            #[test]
            fn ac4_params_differing_from_the_policy() {
                let (e, b) = base();
                e.check(&b.pkg, Some(&b.proof)).unwrap();
                let edits: [(&str, Edit); 5] = [
                    ("census_size", |p| p.census_size += 1),
                    ("num_fields", |p| p.num_fields += 1),
                    ("max_value", |p| p.max_value -= 1),
                    ("theta", |p| p.theta -= 1),
                    ("nu", |p| p.nu -= 1),
                ];
                for (what, edit) in edits {
                    let mut params = e.f.policy.wardens.clone();
                    edit(&mut params);
                    let res = e.v.check(&params, &b.pkg, Some(&b.proof));
                    assert!(
                        matches!(res, Err(ValidityError::Invalid(_))),
                        "{what}: {res:?}"
                    );
                }
            }

            #[test]
            fn register_refuses_another_policy_for_a_registered_election() {
                let (e, _) = base();
                e.v.register(e.f.policy.clone()).unwrap();
                let mut other = e.f.policy.clone();
                other.mode.min_value_sum = 1;
                assert!(matches!(e.v.register(other), Err(CircuitError::Conflict)));
            }

            #[test]
            fn ac4_malformed_proof_bytes() {
                let (e, b) = base();
                let n = b.proof.len();
                for cut in [0, 1, 2, n / 2, n - 1] {
                    e.assert_invalid(&b.pkg, Some(&b.proof[..cut]), &format!("cut at {cut}"));
                }
                let mut long = b.proof.clone();
                long.push(0);
                e.assert_invalid(&b.pkg, Some(&long), "trailing byte");
                let mut big = b.proof.clone();
                big.resize(MAX_PROOF_BYTES + 1, 0);
                e.assert_invalid(&b.pkg, Some(&big), "oversize");
                // `PROOF_VERSION - 1` is the package v3 statement's version (public voter_id).
                let old = PROOF_VERSION - 1;
                for v in [0, 1, old, PROOF_VERSION + 1, PROOF_VERSION ^ 0x10, 0xff] {
                    let mut bad = b.proof.clone();
                    bad[0] = v;
                    e.assert_invalid(&b.pkg, Some(&bad), &format!("version {v}"));
                    let res = e.c.verify(&b.pkg, &bad);
                    assert!(
                        matches!(res, Err(VerifyError::Wire(WireError::Version(x))) if x == v),
                        "version {v}: {res:?}"
                    );
                }
                let mut rng = StdRng::seed_from_u64(0x5eed_0a04);
                for i in 0..100 {
                    let mut buf = vec![0u8; rng.random_range(0..2 * n)];
                    rng.fill_bytes(&mut buf);
                    if let Some(x) = buf.first_mut().filter(|_| i % 2 == 0) {
                        *x = PROOF_VERSION;
                    }
                    e.assert_invalid(&b.pkg, Some(&buf), &format!("random buffer {i}"));
                }
            }

            /// F12: 1 000 single-byte mutations at seeded positions and values; each is rejected
            /// and none panics (checked without the validator's own `catch_unwind`).
            #[test]
            fn ac4_single_byte_mutations() {
                let (e, b) = base();
                let mut rng = StdRng::seed_from_u64(0x5eed_0a05);
                for i in 0..1000 {
                    let mut bad = b.proof.clone();
                    let pos = rng.random_range(0..bad.len());
                    bad[pos] ^= rng.random_range(1..=255u8);
                    match catch_unwind(AssertUnwindSafe(|| e.c.verify(&b.pkg, &bad))) {
                        Ok(Err(_)) => {}
                        Ok(Ok(())) => panic!("mutation {i} at {pos} accepted"),
                        Err(_) => panic!("mutation {i} at {pos} panicked"),
                    }
                }
            }

            /// AC10b and R-T9a-1: two production proofs of one witness differ, in bytes and in the
            /// LogUp terminal of every table (the prover fills the ring from OS entropy).
            #[test]
            fn two_proofs_of_one_witness_differ_in_every_terminal() {
                let (e, b) = base();
                let again = e.prove(&b.pkg, &b.witness, 0, WEIGHT).unwrap();
                e.check(&b.pkg, Some(&again)).unwrap();
                assert_ne!(again, b.proof);
                let terminals = |bytes: &[u8]| {
                    let p = decode_proof(bytes).unwrap();
                    p.lookup_terminals
                        .iter()
                        .map(|t| t.as_ref().map(|t| t.0))
                        .collect::<Vec<_>>()
                };
                let (x, y) = (terminals(&b.proof), terminals(&again));
                assert_eq!(x.len(), $tables);
                for (i, (x, y)) in x.iter().zip(&y).enumerate() {
                    assert!(x.is_some() && y.is_some(), "table {i} is outside the ring");
                    assert_ne!(x, y, "table {i}");
                }
            }

            #[test]
            fn build_ballot_returns_a_checked_envelope() {
                let (e, _) = base();
                let cred = e.f.credential(2, WEIGHT);
                let mut rng = StdRng::seed_from_u64(12);
                let f = &e.f;
                let ballot = |sk: &[u8; 32], rng: &mut StdRng| {
                    build_ballot(&e.c, &f.keys, sk, &VOTES, &cred, rng)
                };
                let env = ballot(&f.secrets[2], &mut rng).unwrap();
                let pkg = parse_package(&f.policy.wardens, &env.package).unwrap();
                assert_ne!(pkg.handle, f.voter_id(2));
                e.check(&pkg, env.validity_proof.as_deref()).unwrap();
                // Package v4 envelope: the handle opening, no voter key or signature.
                assert!(env.voter_pk.is_empty() && env.voter_sig.is_empty());
                let opening = env.opening.clone().unwrap();
                assert_eq!(opening.voter_id, f.voter_id(2));
                assert_eq!(opening.handle(&f.policy.wardens.election_id), pkg.handle);
                // Ballot review M1: two envelopes of one voter share no field but the voter
                // id inside the (never logged) opening.
                let again = ballot(&f.secrets[2], &mut rng).unwrap();
                let other = parse_package(&f.policy.wardens, &again.package).unwrap();
                let o2 = again.opening.clone().unwrap();
                assert_eq!(o2.voter_id, opening.voter_id);
                assert_ne!(o2.rho, opening.rho);
                assert_ne!(other.handle, pkg.handle);
                assert_ne!(other.nonce, pkg.nonce);
                assert_ne!(pkg_digest(&again.package), pkg_digest(&env.package));
                assert_ne!(again.validity_proof, env.validity_proof);
                for (a, b) in pkg.e.iter().zip(&other.e) {
                    assert_ne!(a, b);
                }
                for (a, b) in pkg.cts.iter().zip(&other.cts) {
                    assert_ne!(a.as_bytes(), b.as_bytes());
                }
                for (a, b) in pkg.h.iter().zip(&other.h) {
                    assert_ne!(a, b);
                }
                // The voter id appears in no package or proof byte, only in the opening.
                let vid = f.voter_id(2);
                for env in [&env, &again] {
                    let proof = env.validity_proof.as_deref().unwrap();
                    for bytes in [&env.package[..], proof] {
                        assert!(!bytes.windows(32).any(|w| w == vid));
                    }
                }
                // The enrolment secret of another voter.
                let res = ballot(&f.secrets[3], &mut rng);
                assert!(matches!(res, Err(ProveError::Credential(_))), "{res:?}");
            }

            #[test]
            fn prover_refuses_what_it_cannot_prove() {
                let (e, b) = base();
                // Credential of voter 1 for voter 0's package.
                let cred = e.f.credential(1, WEIGHT);
                let cfg = ProverConfig::from_os().unwrap();
                let res = e.c.prove(&cfg, &b.pkg, &b.witness, &cred);
                assert!(matches!(res, Err(ProveError::Credential(_))), "{res:?}");
                // The credential's weight is not the one the lanes were packed with.
                let res = e.prove(&b.pkg, &b.witness, 0, WEIGHT + 1);
                assert!(
                    matches!(res, Err(ProveError::Witness(WitnessError::Unpack(_)))),
                    "{res:?}"
                );
                // The enrolment secret of voter 1, or another rho: not the package's handle.
                let mut w = decode_witness(&encode_witness(&b.witness)).unwrap();
                w.handle = e.f.secret(1, b.witness.handle.rho);
                let res = e.prove(&b.pkg, &w, 1, WEIGHT);
                assert!(matches!(res, Err(ProveError::Handle)), "{res:?}");
                w.handle = e.f.secret(0, [0; 32]);
                let res = e.prove(&b.pkg, &w, 0, WEIGHT);
                assert!(matches!(res, Err(ProveError::Handle)), "{res:?}");
                // The witness of another package of the voter (its handle opens).
                let (_, other, ow) =
                    e.f.ballot(0, &VOTES, WEIGHT, &mut StdRng::seed_from_u64(11));
                w.handle = ow.handle.clone();
                let res = e.prove(&other, &b.witness, 0, WEIGHT);
                assert!(matches!(res, Err(ProveError::Handle)), "{res:?}");
                let res = e.prove(&other, &w, 0, WEIGHT);
                assert!(
                    matches!(res, Err(ProveError::Witness(WitnessError::Nonce))),
                    "{res:?}"
                );
                let mut pkg = b.pkg.clone();
                pkg.h[2][5] ^= 1;
                let res = e.prove(&pkg, &b.witness, 0, WEIGHT);
                assert!(
                    matches!(res, Err(ProveError::Witness(WitnessError::Package))),
                    "{res:?}"
                );
                // A vote above max_value, packed and shared honestly.
                let (_, pkg, w) =
                    e.f.ballot(0, &[16, 0, 0, 0], WEIGHT, &mut StdRng::seed_from_u64(13));
                let res = e.prove(&pkg, &w, 0, WEIGHT);
                assert!(
                    matches!(res, Err(ProveError::Witness(WitnessError::Ballot(_)))),
                    "{res:?}"
                );
            }
        }
    };
}

level_suite!(l0, 6);

/// Level L0 beyond the shared suite: several credentials of one election.
mod l0_credentials {
    use std::time::Instant;

    use ballot::cspvk::CspVk;
    use ballot::mldsa_ref::{credential_message, verify_with_witness};
    use circuit::config::ProverConfig;
    use csp::Credential;

    use super::*;

    /// AC3: honest proofs at both T_keccak heights (512 rows up to ν = 9, 1024 from ν = 10), up
    /// to the largest committee (θ = ⌈ν/2⌉, n = 8).
    #[test]
    fn l0_honest_proofs_across_committee_sizes() {
        let votes = [3, 0, 15, 7, 1, 2, 9, 4];
        for nu in [3u8, 5, 9, 10, 16] {
            let theta = nu.div_ceil(2);
            let f = fixture(
                nu,
                theta,
                mode(8, true, false),
                1 << 20,
                4,
                60 + u64::from(nu),
            );
            let v = StarkValidator::new();
            v.register(f.policy.clone()).unwrap();
            let c = v.get(&f.policy.wardens.election_id).unwrap();
            let (_, pkg, w) = f.ballot(1, &votes, 3, &mut StdRng::seed_from_u64(61));
            let cfg = ProverConfig::from_os().unwrap();
            let t = Instant::now();
            let proof = c.prove(&cfg, &pkg, &w, &f.credential(1, 3)).unwrap();
            let prove = t.elapsed();
            let t = Instant::now();
            v.check(&f.policy.wardens, &pkg, Some(&proof))
                .unwrap_or_else(|e| panic!("nu {nu}: {e}"));
            eprintln!(
                "l0 nu={nu} theta={theta} n=8: prove {prove:?}, verify {:?}, proof {} bytes",
                t.elapsed(),
                proof.len()
            );
        }
    }

    #[test]
    fn l0_honest_ballots_for_five_credentials() {
        let f = fixture(5, 3, mode(8, true, false), 1 << 20, 6, 41);
        let v = StarkValidator::new();
        v.register(f.policy.clone()).unwrap();
        let c = v.get(&f.policy.wardens.election_id).unwrap();
        let votes = [3, 0, 15, 7, 1, 2, 9, 4];
        for (voter, weight) in [(0, 1), (1, 2), (2, 7), (3, 1000), (4, 1 << 20)] {
            let (_, pkg, w) = f.ballot(voter, &votes, weight, &mut StdRng::seed_from_u64(50));
            let cfg = ProverConfig::from_os().unwrap();
            let proof = c
                .prove(&cfg, &pkg, &w, &f.credential(voter, weight))
                .unwrap();
            v.check(&f.policy.wardens, &pkg, Some(&proof))
                .unwrap_or_else(|e| panic!("voter {voter} weight {weight}: {e}"));
        }
    }

    /// F6: among 200 credentials of one voter (one per weight), the ones with the fewest and
    /// the most ML-DSA hints prove and verify.
    #[test]
    fn l0_honest_ballots_at_the_extreme_hint_counts() {
        let f = fixture(5, 3, mode(8, true, false), 1 << 20, 6, 41);
        let v = StarkValidator::new();
        v.register(f.policy.clone()).unwrap();
        let c = v.get(&f.policy.wardens.election_id).unwrap();
        let vk = CspVk::new(&f.policy.csp_pk).unwrap();
        let (eid, vid) = (f.policy.wardens.election_id, f.voter_id(1));
        // Signing is randomized: the credential counted is the one proved.
        let creds: Vec<(usize, u64, Credential)> = (1..=200)
            .map(|weight| {
                let cred = f.credential(1, weight);
                let msg = credential_message(&eid, &vid, weight);
                let w = verify_with_witness(&vk, &msg, &cred.signature).unwrap();
                (w.h.iter().flatten().filter(|&&h| h).count(), weight, cred)
            })
            .collect();
        let min = creds.iter().min_by_key(|x| (x.0, x.1)).unwrap();
        let max = creds.iter().max_by_key(|x| (x.0, x.1)).unwrap();
        eprintln!(
            "hint counts over 200 credentials: min {} max {}",
            min.0, max.0
        );
        assert!(min.0 < max.0);
        let votes = [3, 0, 15, 7, 1, 2, 9, 4];
        for (hints, weight, cred) in [min, max] {
            let (hints, weight) = (*hints, *weight);
            let (_, pkg, w) = f.ballot(1, &votes, weight, &mut StdRng::seed_from_u64(weight));
            let cfg = ProverConfig::from_os().unwrap();
            let proof = c.prove(&cfg, &pkg, &w, cred).unwrap();
            v.check(&f.policy.wardens, &pkg, Some(&proof))
                .unwrap_or_else(|e| panic!("{hints} hints, weight {weight}: {e}"));
        }
    }
}
