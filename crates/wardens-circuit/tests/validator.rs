//! `StarkValidator` and the ballot prover (AC2, AC4, AC10b), at L0 and, with the
//! `dev-no-credential` feature, at the Dev level; the file compiles without it (F2).

use ballot::mode::BallotMode;
use ballot::params::Level;
use ballot::testing::fixture;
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

#[test]
fn unregistered_election_is_rejected() {
    let f = fixture(3, 2, mode(2, false, false), 100, 4, Level::L0, 7);
    let (_, pkg, _) = f.ballot(0, &[1, 2], 1, &mut StdRng::seed_from_u64(1));
    let v = StarkValidator::new();
    for proof in [None, Some(&[1u8][..])] {
        let res = v.check(&f.policy.wardens, &pkg, proof);
        assert!(matches!(res, Err(ValidityError::Invalid(_))), "{res:?}");
    }
}

/// AC2, AC4 and AC10b on the level `$level`, whose statement has `$tables` instances.
macro_rules! level_suite {
    ($name:ident, $level:expr, $tables:expr) => {
        mod $name {
            use std::panic::{AssertUnwindSafe, catch_unwind};
            use std::sync::{Arc, OnceLock};
            use std::time::Instant;

            use ballot::testing::Fixture;
            use circuit::circuit::{ElectionCircuit, ProveError};
            use circuit::config::ProverConfig;
            use circuit::statement::CircuitError;
            use circuit::voter::build_ballot;
            use circuit::wire::{MAX_PROOF_BYTES, PROOF_VERSION, decode_proof};
            use circuit::witness::WitnessError;
            use rand::{Rng, RngExt};
            use wardens_protocol::package::{Package, PackageWitness, parse_package};
            use wardens_protocol::params::ElectionParams;

            use super::*;

            const LEVEL: Level = $level;
            type Edit = fn(&mut ElectionParams);
            const WEIGHT: u64 = 3;
            const VOTES: [u64; 4] = [3, 0, 15, 7];

            struct Election {
                f: Arc<Fixture>,
                v: StarkValidator,
                c: Arc<ElectionCircuit>,
            }

            fn election(nu: u8, theta: u8, mode: BallotMode, seed: u64) -> Election {
                let f = fixture(nu, theta, mode, 1 << 20, 4, LEVEL, seed);
                let v = StarkValidator::new();
                v.register(f.policy.clone()).unwrap();
                let c = v.get(&f.policy.wardens.election_id).unwrap();
                Election { f, v, c }
            }

            struct Ballot {
                pkg: Package,
                witness: PackageWitness,
                proof: Vec<u8>,
            }

            impl Election {
                fn ballot(&self, voter: usize, votes: &[u64], weight: u64, seed: u64) -> Ballot {
                    let (_, pkg, witness) =
                        self.f
                            .ballot(voter, votes, weight, &mut StdRng::seed_from_u64(seed));
                    let proof = self.prove(&pkg, &witness, voter, weight).unwrap();
                    Ballot {
                        pkg,
                        witness,
                        proof,
                    }
                }

                fn prove(
                    &self,
                    pkg: &Package,
                    w: &PackageWitness,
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

            #[test]
            fn ac4_proof_of_another_voter() {
                let (e, b) = base();
                let other = e.f.voter_id(1);
                let mut pkg = b.pkg.clone();
                pkg.voter_id = other;
                e.assert_invalid(&pkg, Some(&b.proof), "voter_id");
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
                for v in [0, 2, 0xff] {
                    let mut bad = b.proof.clone();
                    bad[0] = v;
                    e.assert_invalid(&b.pkg, Some(&bad), &format!("version {v}"));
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
                    let (p, _) = decode_proof(bytes, None).unwrap();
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
                let env =
                    build_ballot(&e.c, &e.f.keys, &e.f.voters[2], &VOTES, &cred, &mut rng).unwrap();
                let pkg = parse_package(&e.f.policy.wardens, &env.package).unwrap();
                assert_eq!(pkg.voter_id, e.f.voter_id(2));
                e.check(&pkg, env.validity_proof.as_deref()).unwrap();
                // A credential of another voter.
                let res = build_ballot(&e.c, &e.f.keys, &e.f.voters[3], &VOTES, &cred, &mut rng);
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
                // The witness of another package.
                let (_, other, _) =
                    e.f.ballot(0, &VOTES, WEIGHT, &mut StdRng::seed_from_u64(11));
                let res = e.prove(&other, &b.witness, 0, WEIGHT);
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

#[cfg(feature = "dev-no-credential")]
level_suite!(dev, Level::DevNoCredential, 3);
level_suite!(l0, Level::L0, 7);

/// Level L0 beyond the shared suite: several credentials of one election.
mod l0_credentials {
    use circuit::config::ProverConfig;

    use super::*;

    #[test]
    fn l0_honest_ballots_for_five_credentials() {
        let f = fixture(5, 3, mode(8, true, false), 1 << 20, 6, Level::L0, 41);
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
}

/// Level L2 (R-MLDSA lattice core in the STARK; `c_tilde`, `w1` and the weight public).
mod l2 {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::{Arc, OnceLock};
    use std::time::Instant;

    use ballot::cspvk::CspVk;
    use ballot::mldsa_ref::{C_TILDE_LEN, W1_ENC_LEN, credential_message, verify_with_witness};
    use ballot::testing::Fixture;
    use circuit::circuit::{ElectionCircuit, ProveError};
    use circuit::config::ProverConfig;
    use circuit::statement::EXTRAS_LEN_L2;
    use circuit::voter::build_ballot;
    use csp::credential_digest;
    use rand::RngExt;
    use wardens_protocol::package::{Package, parse_package};

    use super::*;

    const VOTES: [u64; 8] = [3, 0, 15, 7, 1, 2, 9, 4];
    const WEIGHT: u64 = 3;

    struct Election {
        f: Arc<Fixture>,
        v: StarkValidator,
        c: Arc<ElectionCircuit>,
    }

    impl Election {
        fn prove(&self, voter: usize, weight: u64, seed: u64) -> (Package, Vec<u8>) {
            let (_, pkg, w) =
                self.f
                    .ballot(voter, &VOTES, weight, &mut StdRng::seed_from_u64(seed));
            let cred = self.f.credential(voter, weight);
            let cfg = ProverConfig::from_os().unwrap();
            let proof = self.c.prove(&cfg, &pkg, &w, &cred).unwrap();
            (pkg, proof)
        }

        fn assert_invalid(&self, pkg: &Package, proof: &[u8], what: &str) {
            let res = catch_unwind(AssertUnwindSafe(|| {
                self.v.check(&self.f.policy.wardens, pkg, Some(proof))
            }));
            assert!(
                matches!(res, Ok(Err(ValidityError::Invalid(_)))),
                "{what}: {res:?}"
            );
        }
    }

    /// ν = 5, θ = 3, n = 8 weighted, and one honest proof of voter 0, shared.
    fn base() -> &'static (Election, Package, Vec<u8>) {
        static BASE: OnceLock<(Election, Package, Vec<u8>)> = OnceLock::new();
        BASE.get_or_init(|| {
            let f = fixture(5, 3, mode(8, true, false), 1 << 20, 4, Level::L2, 31);
            let v = StarkValidator::new();
            v.register(f.policy.clone()).unwrap();
            let c = v.get(&f.policy.wardens.election_id).unwrap();
            let e = Election { f, v, c };
            let t = Instant::now();
            let (pkg, proof) = e.prove(0, WEIGHT, 1);
            let prove = t.elapsed();
            let t = Instant::now();
            e.v.check(&e.f.policy.wardens, &pkg, Some(&proof)).unwrap();
            eprintln!(
                "l2 nu=5 n=8 L={}: prove {prove:?}, verify {:?}, proof {} bytes",
                e.f.policy.packing().lanes,
                t.elapsed(),
                proof.len()
            );
            (e, pkg, proof)
        })
    }

    #[test]
    fn l2_honest_ballots_at_the_extreme_hint_counts() {
        let (e, _, _) = base();
        let vk = CspVk::new(&e.f.policy.csp_pk).unwrap();
        let eid = e.f.policy.wardens.election_id;
        let vid = e.f.voter_id(1);
        // Hint count of 200 credentials of voter 1 (one per weight).
        let counts: Vec<(usize, u64)> = (1..=200)
            .map(|weight| {
                let cred = e.f.credential(1, weight);
                let msg = credential_message(&credential_digest(&eid, &vid, weight));
                let w = verify_with_witness(&vk, &msg, &cred.signature).unwrap();
                (w.h.iter().flatten().filter(|&&h| h).count(), weight)
            })
            .collect();
        let (min, max) = (counts.iter().min().unwrap(), counts.iter().max().unwrap());
        eprintln!(
            "hint counts over 200 credentials: min {} max {}",
            min.0, max.0
        );
        for (seed, &(_, weight)) in [min, max].into_iter().enumerate() {
            let (pkg, proof) = e.prove(1, weight, 40 + seed as u64);
            e.v.check(&e.f.policy.wardens, &pkg, Some(&proof)).unwrap();
        }
        let (pkg, proof) = e.prove(2, 7, 42);
        e.v.check(&e.f.policy.wardens, &pkg, Some(&proof)).unwrap();
    }

    #[test]
    fn l2_changed_public_extras_are_rejected() {
        let (e, pkg, proof) = base();
        let at = proof.len() - EXTRAS_LEN_L2;
        let fields = [
            ("c_tilde", at, at + C_TILDE_LEN),
            ("w1", at + C_TILDE_LEN, at + C_TILDE_LEN + W1_ENC_LEN),
            ("weight", proof.len() - 8, proof.len()),
        ];
        for (what, start, end) in fields {
            for pos in [start, (start + end) / 2, end - 1] {
                let mut bad = proof.clone();
                bad[pos] ^= 1;
                e.assert_invalid(pkg, &bad, &format!("{what} byte {pos}"));
            }
        }
        let mut bad = proof.clone();
        bad[proof.len() - 8..].copy_from_slice(&0u64.to_le_bytes());
        e.assert_invalid(pkg, &bad, "weight 0");
    }

    #[test]
    fn l2_proof_of_another_voter_or_package() {
        let (e, pkg, proof) = base();
        let (_, pkg1, _) = e.f.ballot(1, &VOTES, WEIGHT, &mut StdRng::seed_from_u64(1));
        e.assert_invalid(&pkg1, proof, "package of voter 1");
        let (_, again, _) = e.f.ballot(0, &VOTES, WEIGHT, &mut StdRng::seed_from_u64(2));
        e.assert_invalid(&again, proof, "another package of voter 0");
        let mut other = pkg.clone();
        other.voter_id = e.f.voter_id(2);
        e.assert_invalid(&other, proof, "voter_id");
    }

    #[test]
    fn l2_malformed_and_mutated_proofs_are_rejected() {
        let (e, pkg, proof) = base();
        let n = proof.len();
        for cut in [0, 1, 5, n / 2, n - EXTRAS_LEN_L2, n - 1] {
            e.assert_invalid(pkg, &proof[..cut], &format!("cut at {cut}"));
        }
        let mut long = proof.clone();
        long.push(0);
        e.assert_invalid(pkg, &long, "trailing byte");
        let mut rng = StdRng::seed_from_u64(0x5eed_0a12);
        for i in 0..200 {
            let mut bad = proof.clone();
            let pos = rng.random_range(0..n);
            bad[pos] ^= rng.random_range(1..=255u8);
            match catch_unwind(AssertUnwindSafe(|| e.c.verify(pkg, &bad))) {
                Ok(Err(_)) => {}
                Ok(Ok(())) => panic!("mutation {i} at {pos} accepted"),
                Err(_) => panic!("mutation {i} at {pos} panicked"),
            }
        }
    }

    #[test]
    fn l2_prover_refuses_a_credential_it_cannot_prove() {
        let (e, _, _) = base();
        let (_, pkg, w) = e.f.ballot(0, &VOTES, WEIGHT, &mut StdRng::seed_from_u64(3));
        let cfg = ProverConfig::from_os().unwrap();
        // Another voter's credential; the right voter with another weight.
        let res = e.c.prove(&cfg, &pkg, &w, &e.f.credential(1, WEIGHT));
        assert!(matches!(res, Err(ProveError::Credential(_))), "{res:?}");
        let res = e.c.prove(&cfg, &pkg, &w, &e.f.credential(0, WEIGHT + 1));
        assert!(matches!(res, Err(ProveError::Witness(_))), "{res:?}");
    }

    #[test]
    fn l2_build_ballot_returns_a_checked_envelope() {
        let (e, _, _) = base();
        let cred = e.f.credential(3, 5);
        let mut rng = StdRng::seed_from_u64(4);
        let env = build_ballot(&e.c, &e.f.keys, &e.f.voters[3], &VOTES, &cred, &mut rng).unwrap();
        let pkg = parse_package(&e.f.policy.wardens, &env.package).unwrap();
        e.v.check(&e.f.policy.wardens, &pkg, env.validity_proof.as_deref())
            .unwrap();
    }
}

/// Level L1 (SHAKE256 of ML-DSA in the STARK; only `c_tilde` public, weight and `w1` private).
mod l1 {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::{Arc, OnceLock};
    use std::time::Instant;

    use ballot::mldsa_ref::C_TILDE_LEN;
    use ballot::testing::Fixture;
    use circuit::circuit::{ElectionCircuit, ProveError};
    use circuit::config::ProverConfig;
    use circuit::statement::EXTRAS_LEN_L1;
    use circuit::voter::build_ballot;
    use rand::RngExt;
    use wardens_protocol::package::{Package, parse_package};

    use super::*;

    const VOTES: [u64; 8] = [3, 0, 15, 7, 1, 2, 9, 4];
    const WEIGHT: u64 = 3;

    struct Election {
        f: Arc<Fixture>,
        v: StarkValidator,
        c: Arc<ElectionCircuit>,
    }

    impl Election {
        fn prove(&self, voter: usize, weight: u64, seed: u64) -> (Package, Vec<u8>) {
            let (_, pkg, w) =
                self.f
                    .ballot(voter, &VOTES, weight, &mut StdRng::seed_from_u64(seed));
            let cred = self.f.credential(voter, weight);
            let cfg = ProverConfig::from_os().unwrap();
            let proof = self.c.prove(&cfg, &pkg, &w, &cred).unwrap();
            (pkg, proof)
        }

        fn assert_invalid(&self, pkg: &Package, proof: &[u8], what: &str) {
            let res = catch_unwind(AssertUnwindSafe(|| {
                self.v.check(&self.f.policy.wardens, pkg, Some(proof))
            }));
            assert!(
                matches!(res, Ok(Err(ValidityError::Invalid(_)))),
                "{what}: {res:?}"
            );
        }
    }

    /// ν = 5, θ = 3, n = 8 weighted, and one honest proof of voter 0, shared.
    fn base() -> &'static (Election, Package, Vec<u8>) {
        static BASE: OnceLock<(Election, Package, Vec<u8>)> = OnceLock::new();
        BASE.get_or_init(|| {
            let f = fixture(5, 3, mode(8, true, false), 1 << 20, 4, Level::L1, 33);
            let v = StarkValidator::new();
            v.register(f.policy.clone()).unwrap();
            let c = v.get(&f.policy.wardens.election_id).unwrap();
            let e = Election { f, v, c };
            let t = Instant::now();
            let (pkg, proof) = e.prove(0, WEIGHT, 1);
            let prove = t.elapsed();
            let t = Instant::now();
            e.v.check(&e.f.policy.wardens, &pkg, Some(&proof)).unwrap();
            eprintln!(
                "l1 nu=5 n=8 L={}: prove {prove:?}, verify {:?}, proof {} bytes",
                e.f.policy.packing().lanes,
                t.elapsed(),
                proof.len()
            );
            (e, pkg, proof)
        })
    }

    #[test]
    fn l1_honest_ballots_for_three_credentials() {
        let (e, _, _) = base();
        for (voter, weight) in [(1, 1), (2, 7), (3, 1 << 20)] {
            let (pkg, proof) = e.prove(voter, weight, 10 + voter as u64);
            e.v.check(&e.f.policy.wardens, &pkg, Some(&proof)).unwrap();
        }
    }

    #[test]
    fn l1_changed_c_tilde_is_rejected() {
        let (e, pkg, proof) = base();
        let at = proof.len() - EXTRAS_LEN_L1;
        for pos in [at, at + C_TILDE_LEN / 2, proof.len() - 1] {
            let mut bad = proof.clone();
            bad[pos] ^= 1;
            e.assert_invalid(pkg, &bad, &format!("c_tilde byte {pos}"));
        }
    }

    #[test]
    fn l1_proof_of_another_voter_or_package() {
        let (e, pkg, proof) = base();
        let (_, pkg1, _) = e.f.ballot(1, &VOTES, WEIGHT, &mut StdRng::seed_from_u64(1));
        e.assert_invalid(&pkg1, proof, "package of voter 1");
        let (_, again, _) = e.f.ballot(0, &VOTES, WEIGHT, &mut StdRng::seed_from_u64(2));
        e.assert_invalid(&again, proof, "another package of voter 0");
        let mut other = pkg.clone();
        other.voter_id = e.f.voter_id(2);
        e.assert_invalid(&other, proof, "voter_id");
    }

    #[test]
    fn l1_malformed_and_mutated_proofs_are_rejected() {
        let (e, pkg, proof) = base();
        let n = proof.len();
        for cut in [0, 1, 5, n / 2, n - EXTRAS_LEN_L1, n - 1] {
            e.assert_invalid(pkg, &proof[..cut], &format!("cut at {cut}"));
        }
        let mut long = proof.clone();
        long.push(0);
        e.assert_invalid(pkg, &long, "trailing byte");
        let mut rng = StdRng::seed_from_u64(0x5eed_0a11);
        for i in 0..64 {
            let mut bad = proof.clone();
            let pos = rng.random_range(0..n);
            bad[pos] ^= rng.random_range(1..=255u8);
            match catch_unwind(AssertUnwindSafe(|| e.c.verify(pkg, &bad))) {
                Ok(Err(_)) => {}
                Ok(Ok(())) => panic!("mutation {i} at {pos} accepted"),
                Err(_) => panic!("mutation {i} at {pos} panicked"),
            }
        }
    }

    #[test]
    fn l1_prover_refuses_a_credential_it_cannot_prove() {
        let (e, _, _) = base();
        let (_, pkg, w) = e.f.ballot(0, &VOTES, WEIGHT, &mut StdRng::seed_from_u64(3));
        let cfg = ProverConfig::from_os().unwrap();
        let res = e.c.prove(&cfg, &pkg, &w, &e.f.credential(1, WEIGHT));
        assert!(matches!(res, Err(ProveError::Credential(_))), "{res:?}");
        let res = e.c.prove(&cfg, &pkg, &w, &e.f.credential(0, WEIGHT + 1));
        assert!(matches!(res, Err(ProveError::Witness(_))), "{res:?}");
    }

    #[test]
    fn l1_build_ballot_returns_a_checked_envelope() {
        let (e, _, _) = base();
        let cred = e.f.credential(3, 5);
        let mut rng = StdRng::seed_from_u64(4);
        let env = build_ballot(&e.c, &e.f.keys, &e.f.voters[3], &VOTES, &cred, &mut rng).unwrap();
        let pkg = parse_package(&e.f.policy.wardens, &env.package).unwrap();
        e.v.check(&e.f.policy.wardens, &pkg, env.validity_proof.as_deref())
            .unwrap();
    }
}
