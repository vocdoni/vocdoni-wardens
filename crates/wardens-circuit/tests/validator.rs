//! `StarkValidator` and the ballot prover.

use rand::SeedableRng;
use rand::rngs::StdRng;
use wardens_ballot::mode::BallotMode;
use wardens_ballot::params::StarkElectionParams;
use wardens_ballot::testing::fixture;
use wardens_circuit::validator::StarkValidator;
use wardens_protocol::params::{ElectionParams, Eligibility};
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

/// The public values digest exactly the public form of the bytes `parse_full_package` read, also
/// for packages the builder never emits: random ciphertexts, voter id and nonce, every
/// `t1 = p − 1` and all-zero `t0`.
#[test]
fn public_values_digest_the_bytes_of_unusual_packages() {
    use rand::Rng;
    use wardens_ballot::public::{PV_PKG_DIGEST, PV_T0, public_values, words_le};
    use wardens_crypto::P;
    use wardens_protocol::package::{
        CAST_AT_RANGE, HEADER_LEN, PackageLayout, full_pkg_digest, parse_full_package,
    };

    let f = fixture(3, 2, mode(2, false, false), 100, 4, 7);
    let params = &f.policy.wardens;
    let layout = PackageLayout::new(params);
    let mut rng = StdRng::seed_from_u64(0x5eed_0b01);
    for _ in 0..4 {
        let (mut b, _, _) = f.ballot(0, &[1, 2], 1, &mut rng);
        // Voter id and nonce; the weight (bytes 97..105) must stay in range to parse.
        rng.fill_bytes(&mut b[33..HEADER_LEN - 16]);
        rng.fill_bytes(&mut b[CAST_AT_RANGE]);
        for i in 1..=params.nu {
            rng.fill_bytes(&mut b[layout.ct_range(i).unwrap()]);
            for at in layout.t1_range(i).unwrap().step_by(8) {
                b[at..at + 8].copy_from_slice(&(P - 1).to_le_bytes());
            }
            b[layout.t0_range(i).unwrap()].fill(0);
        }
        let pkg = parse_full_package(params, &b).unwrap().package;
        assert!(
            pkg.commitments
                .iter()
                .all(|c| c.t1.iter().all(|x| x.value() == P - 1))
        );
        let pv = public_values(&f.policy, &pkg, 1).unwrap();
        let digest = full_pkg_digest(params, &b).unwrap();
        assert_eq!(pv[PV_PKG_DIGEST..PV_T0], words_le(&digest));
    }
}

#[test]
fn unregistered_election_is_rejected() {
    let f = fixture(3, 2, mode(2, false, false), 100, 4, 7);
    let (_, pkg, _) = f.ballot(0, &[1, 2], 1, &mut StdRng::seed_from_u64(1));
    let v = StarkValidator::new();
    for proof in [None, Some(&[1u8][..])] {
        let res = v.check(&f.policy.wardens, &pkg, 1, proof);
        assert!(matches!(res, Err(ValidityError::Invalid(_))), "{res:?}");
    }
}

/// `serves` admits only a registered election with the policy's params, so the hub creates and
/// a warden keys nothing else; `unregister` (an election that ended) withdraws it.
#[test]
fn serves_only_registered_elections_with_the_policys_params() {
    use wardens_ballot::validator::PolicyValidator;
    let f = fixture(3, 2, mode(2, false, false), 100, 4, 8);
    let refused = |v: &StarkValidator, p: &ElectionParams, why: &str| match v.serves(p) {
        Err(ValidityError::Invalid(e)) => assert!(e.contains(why), "{e}"),
        other => panic!("{why}: {other:?}"),
    };
    let verified = f.policy.clone();
    let v = StarkValidator::new();
    refused(&v, &verified.wardens, "not registered");
    PolicyValidator::register(&v, &verified).unwrap();
    PolicyValidator::register(&v, &verified).unwrap();
    assert_eq!(v.len(), 1);
    assert_eq!(v.serves(&verified.wardens), Ok(()));
    let mut other = verified.wardens.clone();
    other.ballot_rules[0] ^= 1;
    refused(&v, &other, "ballot_rules");
    let mut other = verified.wardens.clone();
    other.end += 1;
    refused(&v, &other, "differ");
    v.unregister(&verified.wardens.election_id);
    assert!(v.is_empty());
    refused(&v, &verified.wardens, "not registered");
}

/// The policy's census check (`StarkElectionParams::check_census`) runs through the validator,
/// which the hub and every warden call at creation and at the key ceremony: a weight below the
/// cheapest ballot's cost (`CensusBelowCost`) or above `max_weight` is refused.
#[test]
fn the_validator_checks_the_census_against_the_policy() {
    use wardens_protocol::params::{CensusEntry, census_root};
    let m = BallotMode {
        num_fields: 2,
        min_value: 1,
        max_value: 15,
        unique_values: false,
        cost_exponent: 1,
        max_value_sum: 0,
        min_value_sum: 0,
        cost_from_weight: true,
        weighted: false,
    };
    let f = fixture(3, 2, m, 100, 4, 9);
    let census = |w: u64| {
        let mut c: Vec<CensusEntry> = f
            .voters
            .iter()
            .map(|v| CensusEntry {
                voter_id: wardens_protocol::params::voter_id(v.public_key().as_bytes()),
                weight: w,
            })
            .collect();
        c.sort_by_key(|e| e.voter_id);
        c
    };
    // Two fields of at least 1, each costing its value: a weight below 2 can cast nothing.
    for (w, ok) in [(1, false), (2, true), (100, true), (101, false)] {
        let c = census(w);
        let mut wardens = f.policy.wardens.clone();
        wardens.eligibility = Eligibility::Census {
            root: census_root(&c).unwrap(),
            size: c.len() as u32,
        };
        let policy = StarkElectionParams::new(wardens, m, 100).unwrap();
        let v = StarkValidator::new();
        assert!(v.check_census(&policy.wardens, &c).is_err(), "unregistered");
        v.register(policy.clone()).unwrap();
        let got = v.check_census(&policy.wardens, &c);
        assert_eq!(got.is_ok(), ok, "weight {w}: {got:?}");
    }
}

/// Honest, refused and repeated ballot proofs on the real statement.
mod ballot_proof {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::{Arc, OnceLock};
    use std::time::Instant;

    use rand::{Rng, RngExt};
    use wardens_ballot::public::{LayoutError, PV_PKG_DIGEST, PV_T0, public_values, words_le};
    use wardens_ballot::testing::Fixture;
    use wardens_circuit::circuit::{ElectionCircuit, ProveError, VerifyError};
    use wardens_circuit::config::ProverConfig;
    use wardens_circuit::stark::StarkError;
    use wardens_circuit::statement::CircuitError;
    use wardens_circuit::voter::build_ballot;
    use wardens_circuit::wire::{MAX_PROOF_BYTES, PROOF_VERSION, WireError, decode_proof};
    use wardens_circuit::witness::WitnessError;
    use wardens_crypto::Fp;
    use wardens_protocol::package::{
        HEADER_LEN, Package, PackageLayout, PackageWitness, full_pkg_digest, parse_full_package,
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
        witness: PackageWitness,
        proof: Vec<u8>,
    }

    impl Election {
        fn ballot(&self, voter: usize, votes: &[u64], weight: u64, seed: u64) -> Ballot {
            let (bytes, pkg, witness) =
                self.f
                    .ballot(voter, votes, weight, &mut StdRng::seed_from_u64(seed));
            let proof = self.prove(&pkg, &witness, weight).unwrap();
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
            w: &PackageWitness,
            weight: u64,
        ) -> Result<Vec<u8>, ProveError> {
            let cfg = ProverConfig::from_os().unwrap();
            self.c.prove(&cfg, pkg, w, weight)
        }

        fn check(
            &self,
            pkg: &Package,
            weight: u64,
            proof: Option<&[u8]>,
        ) -> Result<(), ValidityError> {
            self.v.check(&self.f.policy.wardens, pkg, weight, proof)
        }

        /// `b`'s package bytes after `edit`, parsed as the hub parses them; the digest
        /// the verifier recomputes covers exactly these bytes.
        fn reparse(&self, b: &Ballot, edit: impl FnOnce(&mut Vec<u8>)) -> Package {
            let mut bytes = b.bytes.clone();
            edit(&mut bytes);
            let pkg = parse_full_package(&self.f.policy.wardens, &bytes)
                .unwrap()
                .package;
            let pv = public_values(&self.f.policy, &pkg, pkg.weight).unwrap();
            let digest = full_pkg_digest(&self.f.policy.wardens, &bytes).unwrap();
            assert_eq!(pv[PV_PKG_DIGEST..PV_T0], words_le(&digest));
            pkg
        }

        /// Rejected by the validator at `weight`, and by the STARK itself rather than a shape
        /// check.
        fn assert_unbound_at(&self, pkg: &Package, weight: u64, proof: &[u8], what: &str) {
            let res = self.check(pkg, weight, Some(proof));
            assert!(
                matches!(res, Err(ValidityError::Invalid(_))),
                "{what}: {res:?}"
            );
            match self.c.verify(pkg, weight, proof) {
                Err(VerifyError::Stark(StarkError::Verify(e))) => {
                    assert!(!e.contains("InvalidProofShape"), "{what}: {e}");
                }
                res => panic!("{what}: {res:?}"),
            }
        }

        fn assert_unbound(&self, pkg: &Package, proof: &[u8], what: &str) {
            self.assert_unbound_at(pkg, WEIGHT, proof, what);
        }

        fn assert_invalid(&self, pkg: &Package, proof: Option<&[u8]>, what: &str) {
            let res = self.check(pkg, WEIGHT, proof);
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
            e.check(&b.pkg, WEIGHT, Some(&b.proof)).unwrap();
            eprintln!(
                "nu=5 n=4 L=2: prove {prove:?}, verify {:?}, proof {} bytes",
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
                    let votes: Vec<u64> = (0..u64::from(n)).map(|j| (5 * j + 1) % 16).collect();
                    // cost_from_weight: the weight bounds Σ v_j.
                    let weight = if cfw {
                        votes.iter().sum::<u64>().max(1)
                    } else {
                        7
                    };
                    let b = e.ballot(1, &votes, weight, 100 + u64::from(nu));
                    e.check(&b.pkg, weight, Some(&b.proof))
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
    fn ac4_proof_for_another_nonce_t0_or_t1() {
        let (e, b) = base();
        let mut pkg = b.pkg.clone();
        pkg.nonce[31] ^= 1;
        e.assert_invalid(&pkg, Some(&b.proof), "nonce");
        let last = b.pkg.commitments.len() - 1;
        for (i, at) in [(0, 0), (last, b.pkg.commitments[last].t0.len() - 1)] {
            let mut pkg = b.pkg.clone();
            pkg.commitments[i].t0[at] += Fp::ONE;
            e.assert_unbound(&pkg, &b.proof, &format!("t0_{i}[{at}]"));
        }
        for (i, l) in [(0, 0), (last, 1)] {
            let mut pkg = b.pkg.clone();
            pkg.commitments[i].t1[l] += Fp::ONE;
            e.assert_unbound(&pkg, &b.proof, &format!("t1_{i}[{l}]"));
        }
        // Same voter, same votes, another package: a fresh nonce, t0 and t1.
        let (_, other, _) =
            e.f.ballot(0, &VOTES, WEIGHT, &mut StdRng::seed_from_u64(11));
        e.assert_invalid(&other, Some(&b.proof), "another package of the voter");
    }

    /// The proof binds the package digest, so each `cd_i` and the `cast_at` no constraint
    /// reads: one flipped ciphertext byte (a new `cd_i`), a flipped nonce or `cast_at` byte and
    /// two swapped ciphertexts.
    #[test]
    fn ac4_proof_for_another_ciphertext_or_nonce() {
        let (e, b) = base();
        e.check(&e.reparse(b, |_| {}), WEIGHT, Some(&b.proof))
            .unwrap();
        let layout = PackageLayout::new(&e.f.policy.wardens);
        for i in [1, e.f.policy.wardens.nu] {
            let at = layout.ct_range(i).unwrap().start + 17;
            let pkg = e.reparse(b, |x| x[at] ^= 1);
            assert_eq!(
                (&pkg.commitments, pkg.nonce),
                (&b.pkg.commitments, b.pkg.nonce)
            );
            assert_ne!(pkg.cds, b.pkg.cds);
            e.assert_unbound(&pkg, &b.proof, &format!("ct_{i} byte"));
        }
        let pkg = e.reparse(b, |x| x[HEADER_LEN - 17] ^= 1);
        assert_ne!(pkg.nonce, b.pkg.nonce);
        e.assert_unbound(&pkg, &b.proof, "nonce byte");
        let pkg = e.reparse(b, |x| x[HEADER_LEN - 8] ^= 1);
        assert_ne!(pkg.cast_at, b.pkg.cast_at);
        assert_eq!(pkg.nonce, b.pkg.nonce);
        e.assert_unbound(&pkg, &b.proof, "cast_at byte");
        // The header weight: refused natively at the census weight, and by the STARK at the
        // header's own, since the proof was made for the package bytes with the other weight.
        let pkg = e.reparse(b, |x| x[HEADER_LEN - 16] ^= 1);
        assert_ne!(pkg.weight, b.pkg.weight);
        assert!(matches!(
            e.c.verify(&pkg, WEIGHT, &b.proof),
            Err(VerifyError::Layout(LayoutError::PackageWeight))
        ));
        e.assert_unbound_at(&pkg, pkg.weight, &b.proof, "weight byte");
        let (r1, r2) = (layout.ct_range(1).unwrap(), layout.ct_range(2).unwrap());
        let pkg = e.reparse(b, |x| {
            let first = x[r1.clone()].to_vec();
            x.copy_within(r2.clone(), r1.start);
            x[r2].copy_from_slice(&first);
        });
        assert_eq!((&pkg.cds[0], &pkg.cds[1]), (&b.pkg.cds[1], &b.pkg.cds[0]));
        assert_eq!(&pkg.commitments, &b.pkg.commitments);
        e.assert_unbound(&pkg, &b.proof, "ct_1 and ct_2 swapped");
    }

    /// The public values carry the digest the hub computes over the voter's bytes.
    #[test]
    fn public_values_carry_the_package_digest() {
        let (e, b) = base();
        let pv = public_values(&e.f.policy, &b.pkg, WEIGHT).unwrap();
        let digest = full_pkg_digest(&e.f.policy.wardens, &b.bytes).unwrap();
        assert_eq!(pv[PV_PKG_DIGEST..PV_T0], words_le(&digest));
    }

    #[test]
    fn ac4_proof_of_another_election() {
        let (a, b) = base();
        // Election B: same shape, other organizer and wardens.
        let other = election(5, 3, mode(4, true, false), 2);
        a.v.register(other.f.policy.clone()).unwrap();
        let (_, pkg_b, _) = other
            .f
            .ballot(0, &VOTES, WEIGHT, &mut StdRng::seed_from_u64(10));
        let res = (a.v).check(&other.f.policy.wardens, &pkg_b, WEIGHT, Some(&b.proof));
        assert!(matches!(res, Err(ValidityError::Invalid(_))), "{res:?}");
        // A's package and proof presented under B's params.
        let res = (a.v).check(&other.f.policy.wardens, &b.pkg, WEIGHT, Some(&b.proof));
        assert!(matches!(res, Err(ValidityError::Invalid(_))), "{res:?}");
        let mut pkg = b.pkg.clone();
        pkg.election_id = other.f.policy.wardens.election_id;
        a.assert_invalid(&pkg, Some(&b.proof), "election id");
    }

    #[test]
    fn ac4_params_differing_from_the_policy() {
        let (e, b) = base();
        e.check(&b.pkg, WEIGHT, Some(&b.proof)).unwrap();
        let edits: [(&str, Edit); 5] = [
            ("voter cap", |p| {
                if let Eligibility::Census { size, .. } = &mut p.eligibility {
                    *size += 1;
                }
            }),
            ("num_fields", |p| p.num_fields += 1),
            ("max_value", |p| p.max_value -= 1),
            ("theta", |p| p.theta -= 1),
            ("nu", |p| p.nu -= 1),
        ];
        for (what, edit) in edits {
            let mut params = e.f.policy.wardens.clone();
            edit(&mut params);
            let res = e.v.check(&params, &b.pkg, WEIGHT, Some(&b.proof));
            assert!(
                matches!(res, Err(ValidityError::Invalid(_))),
                "{what}: {res:?}"
            );
        }
        // Signed rules other than the registered policy's are refused by name.
        let mut params = e.f.policy.wardens.clone();
        params.ballot_rules[0] ^= 1;
        let res = e.v.check(&params, &b.pkg, WEIGHT, Some(&b.proof));
        assert!(
            matches!(&res, Err(ValidityError::Invalid(why)) if why.contains("ballot_rules")),
            "{res:?}"
        );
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
        // Every byte an earlier ballot statement used, the other profile and unused ones.
        let earlier = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x12, 0x13, 0x14, 0x15, 0x16, 0xA5,
        ];
        let others = [0, PROOF_VERSION + 1, PROOF_VERSION ^ 0x10, 0xff];
        for v in earlier.into_iter().chain(others) {
            let mut bad = b.proof.clone();
            bad[0] = v;
            e.assert_invalid(&b.pkg, Some(&bad), &format!("version {v}"));
            let res = e.c.verify(&b.pkg, WEIGHT, &bad);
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

    /// 1 000 single-byte mutations at seeded positions and values; each is rejected
    /// and none panics (checked without the validator's own `catch_unwind`).
    #[test]
    fn ac4_single_byte_mutations() {
        let (e, b) = base();
        let mut rng = StdRng::seed_from_u64(0x5eed_0a05);
        for i in 0..1000 {
            let mut bad = b.proof.clone();
            let pos = rng.random_range(0..bad.len());
            bad[pos] ^= rng.random_range(1..=255u8);
            match catch_unwind(AssertUnwindSafe(|| e.c.verify(&b.pkg, WEIGHT, &bad))) {
                Ok(Err(_)) => {}
                Ok(Ok(())) => panic!("mutation {i} at {pos} accepted"),
                Err(_) => panic!("mutation {i} at {pos} panicked"),
            }
        }
    }

    /// Two production proofs of one witness differ, in bytes and in the
    /// LogUp terminal of every table (the prover fills the ring from OS entropy).
    #[test]
    fn two_proofs_of_one_witness_differ_in_every_terminal() {
        let (e, b) = base();
        let again = e.prove(&b.pkg, &b.witness, WEIGHT).unwrap();
        e.check(&b.pkg, WEIGHT, Some(&again)).unwrap();
        assert_ne!(again, b.proof);
        let terminals = |bytes: &[u8]| {
            let p = decode_proof(bytes).unwrap();
            p.lookup_terminals
                .iter()
                .map(|t| t.as_ref().map(|t| t.0))
                .collect::<Vec<_>>()
        };
        let (x, y) = (terminals(&b.proof), terminals(&again));
        assert_eq!(x.len(), 4);
        for (i, (x, y)) in x.iter().zip(&y).enumerate() {
            assert!(x.is_some() && y.is_some(), "table {i} is outside the ring");
            assert_ne!(x, y, "table {i}");
        }
    }

    /// A proof made for weight `w` fails against every census weight `w' != w`,
    /// in the STARK for `w'` within `[1, max_weight]` and natively outside it.
    #[test]
    fn ac4_proof_for_another_weight() {
        let (e, b) = base();
        let max = e.f.policy.max_weight;
        // A census weight other than the header's is refused before the proof is read.
        for w in [1, WEIGHT - 1, WEIGHT + 1, max] {
            let res = e.check(&b.pkg, w, Some(&b.proof));
            assert!(
                matches!(&res, Err(ValidityError::Invalid(m)) if m.contains("header")),
                "weight {w}: {res:?}"
            );
            assert!(matches!(
                e.c.verify(&b.pkg, w, &b.proof),
                Err(VerifyError::Layout(LayoutError::PackageWeight))
            ));
        }
        for w in [0, max + 1, wardens_crypto::P + 1, u64::MAX] {
            let res = e.check(&b.pkg, w, Some(&b.proof));
            assert!(
                matches!(&res, Err(ValidityError::Invalid(m)) if m.contains("weight outside")),
                "weight {w}: {res:?}"
            );
        }
    }

    #[test]
    fn build_ballot_returns_a_checked_envelope() {
        let (e, _) = base();
        let mut rng = StdRng::seed_from_u64(12);
        let env = build_ballot(
            &e.c,
            &e.f.keys,
            &e.f.voters[2],
            &VOTES,
            WEIGHT,
            e.f.keys.params.start,
            &mut rng,
        )
        .unwrap();
        let pkg = parse_full_package(&e.f.policy.wardens, &env.package)
            .unwrap()
            .package;
        assert_eq!(pkg.voter_id, e.f.voter_id(2));
        e.check(&pkg, WEIGHT, env.validity_proof.as_deref())
            .unwrap();
        for w in [0, e.f.policy.max_weight + 1] {
            let res = build_ballot(
                &e.c,
                &e.f.keys,
                &e.f.voters[2],
                &VOTES,
                w,
                e.f.keys.params.start,
                &mut rng,
            );
            assert!(matches!(res, Err(ProveError::Weight)), "{w}: {res:?}");
        }
    }

    #[test]
    fn prover_refuses_what_it_cannot_prove() {
        let (e, b) = base();
        // A weight the lanes were not packed with.
        let res = e.prove(&b.pkg, &b.witness, WEIGHT + 1);
        assert!(
            matches!(res, Err(ProveError::Witness(WitnessError::Unpack(_)))),
            "{res:?}"
        );
        // The witness of another package.
        let (_, other, _) =
            e.f.ballot(0, &VOTES, WEIGHT, &mut StdRng::seed_from_u64(11));
        let res = e.prove(&other, &b.witness, WEIGHT);
        assert!(
            matches!(res, Err(ProveError::Witness(WitnessError::Nonce))),
            "{res:?}"
        );
        let mut pkg = b.pkg.clone();
        pkg.commitments[2].t0[5] += Fp::ONE;
        let res = e.prove(&pkg, &b.witness, WEIGHT);
        assert!(
            matches!(res, Err(ProveError::Witness(WitnessError::Package))),
            "{res:?}"
        );
        // A vote above max_value, packed and shared honestly.
        let (_, pkg, w) =
            e.f.ballot(0, &[16, 0, 0, 0], WEIGHT, &mut StdRng::seed_from_u64(13));
        let res = e.prove(&pkg, &w, WEIGHT);
        assert!(
            matches!(res, Err(ProveError::Witness(WitnessError::Ballot(_)))),
            "{res:?}"
        );
    }
}

/// Honest proofs beyond the shared suite: committee sizes and weights.
mod shapes {
    use std::time::Instant;

    use wardens_circuit::config::ProverConfig;

    use super::*;

    /// Honest proofs at every T_ntt height (128, 256 and 512 rows), up to the largest
    /// committee (θ = ⌈ν/2⌉, n = 8).
    #[test]
    fn honest_proofs_across_committee_sizes() {
        let votes = [3, 0, 15, 7, 1, 2, 9, 4];
        for nu in [3u8, 5, 8, 16] {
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
            let proof = c.prove(&cfg, &pkg, &w, 3).unwrap();
            let prove = t.elapsed();
            let t = Instant::now();
            v.check(&f.policy.wardens, &pkg, 3, Some(&proof))
                .unwrap_or_else(|e| panic!("nu {nu}: {e}"));
            eprintln!(
                "nu={nu} theta={theta} n=8: prove {prove:?}, verify {:?}, proof {} bytes",
                t.elapsed(),
                proof.len()
            );
        }
    }

    /// Weights from 1 to `max_weight`, each proved and verified for its own weight only.
    #[test]
    fn honest_ballots_at_five_weights() {
        let f = fixture(5, 3, mode(8, true, false), 1 << 20, 6, 41);
        let v = StarkValidator::new();
        v.register(f.policy.clone()).unwrap();
        let c = v.get(&f.policy.wardens.election_id).unwrap();
        let votes = [3, 0, 15, 7, 1, 2, 9, 4];
        for (voter, weight) in [(0, 1), (1, 2), (2, 7), (3, 1000), (4, 1 << 20)] {
            let (_, pkg, w) = f.ballot(voter, &votes, weight, &mut StdRng::seed_from_u64(50));
            let cfg = ProverConfig::from_os().unwrap();
            let proof = c.prove(&cfg, &pkg, &w, weight).unwrap();
            v.check(&f.policy.wardens, &pkg, weight, Some(&proof))
                .unwrap_or_else(|e| panic!("voter {voter} weight {weight}: {e}"));
            let other = if weight == 1 { 2 } else { weight - 1 };
            assert!(
                v.check(&f.policy.wardens, &pkg, other, Some(&proof))
                    .is_err(),
                "weight {weight} verified as {other}"
            );
        }
    }
}

/// Earlier elections' ν = 5, 8-field ballots, each recorded before the next suite: `p16x4.*`
/// (`0xB5`), `b6c6.*` (`0xB6`) and `b7c7.*` (`0xB7` under `0xB7 0xC7`) in `tests/fixtures`. Only
/// the auditing validator takes their suites, and no prover makes one.
mod legacy {
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use wardens_ballot::params::{
        LEGACY_PROOF_SUITES, PROOF_SUITE, StarkElectionParams, rules_digest_for,
    };
    use wardens_ballot::testing::fixture;
    use wardens_ballot::validator::{PolicyValidator, policy_of};
    use wardens_circuit::circuit::{ElectionCircuit, ProveError, VerifyError};
    use wardens_circuit::config::ProverConfig;
    use wardens_circuit::statement::CircuitError;
    use wardens_circuit::validator::StarkValidator;
    use wardens_circuit::wire::{LEGACY_PROOF_VERSIONS, PROOF_VERSION, WireError};
    use wardens_protocol::package::{Package, parse_package};
    use wardens_protocol::params::ElectionParams;
    use wardens_protocol::validator::{BallotValidator, ValidityError};

    use super::mode;

    /// The fixture ballot's census weight.
    const WEIGHT: u64 = 1;

    struct Recorded {
        policy: StarkElectionParams,
        package: Package,
        proof: &'static [u8],
        /// The caps of its profile, in digests.
        cap: usize,
    }

    fn recorded_of(files: [&'static [u8]; 4], cap: usize) -> Recorded {
        let [params, policy, package, proof] = files;
        let params = ElectionParams::decode_canonical(params).unwrap();
        let policy = policy_of(&params, policy).unwrap();
        let package = parse_package(&params, package).unwrap();
        Recorded {
            policy,
            package,
            proof,
            cap,
        }
    }

    /// The `0xB5` recording, then the `0xB6` one.
    fn recorded() -> [Recorded; 2] {
        [
            recorded_of(
                [
                    include_bytes!("fixtures/p16x4.params"),
                    include_bytes!("fixtures/p16x4.policy"),
                    include_bytes!("fixtures/p16x4.package"),
                    include_bytes!("fixtures/p16x4.proof"),
                ],
                1,
            ),
            recorded_of(
                [
                    include_bytes!("fixtures/b6c6.params"),
                    include_bytes!("fixtures/b6c6.policy"),
                    include_bytes!("fixtures/b6c6.package"),
                    include_bytes!("fixtures/b6c6.proof"),
                ],
                32,
            ),
        ]
    }

    /// `policy` with its params' `ballot_rules` under `suite`.
    fn under(policy: &StarkElectionParams, suite: [u8; 2]) -> StarkElectionParams {
        let mut w = policy.wardens.clone();
        w.ballot_rules = rules_digest_for(suite, &policy.mode, policy.max_weight, policy.packing());
        StarkElectionParams::new(w, policy.mode, policy.max_weight).unwrap()
    }

    #[test]
    fn a_legacy_suite_policy_is_refused_by_new_and_registered_by_auditing() {
        let [b5, b6] = recorded();
        assert_eq!(b5.policy.suite(), LEGACY_PROOF_SUITES[0]);
        assert_eq!(b6.policy.suite(), LEGACY_PROOF_SUITES[2]);
        for r in [b5, b6] {
            let daemon = StarkValidator::new();
            let res = daemon.register(r.policy.clone());
            assert!(matches!(res, Err(CircuitError::Suite)), "{res:?}");
            let res = PolicyValidator::register(&daemon, &r.policy);
            assert!(matches!(res, Err(ValidityError::Invalid(_))), "{res:?}");
            assert!(daemon.is_empty() && daemon.serves(&r.policy.wardens).is_err());
            let current = under(&r.policy, PROOF_SUITE);
            daemon.register(current.clone()).unwrap();
            assert_eq!(daemon.serves(&current.wardens), Ok(()));

            let auditor = StarkValidator::auditing();
            auditor.register(r.policy.clone()).unwrap();
            assert_eq!(auditor.serves(&r.policy.wardens), Ok(()));
            assert_eq!(auditor.max_weight(&r.policy.wardens), Some(WEIGHT));
            let f = fixture(3, 2, mode(2, false, false), 100, 4, 7);
            auditor.register(f.policy.clone()).unwrap();
            assert_eq!(auditor.len(), 2);
        }
    }

    #[test]
    fn the_legacy_fixtures_verify_under_auditing_and_fail_under_new() {
        for (r, version) in recorded().into_iter().zip(LEGACY_PROOF_VERSIONS) {
            assert_eq!(r.proof[0], version);
            let auditor = StarkValidator::auditing();
            auditor.register(r.policy.clone()).unwrap();
            let check = |v: &StarkValidator, p: &ElectionParams| {
                v.check(p, &r.package, WEIGHT, Some(r.proof))
            };
            assert_eq!(check(&auditor, &r.policy.wardens), Ok(()));
            let mut tampered = r.proof.to_vec();
            let mid = tampered.len() / 2;
            tampered[mid] ^= 1;
            let res = auditor.check(&r.policy.wardens, &r.package, WEIGHT, Some(&tampered));
            assert!(matches!(res, Err(ValidityError::Invalid(_))), "{res:?}");

            let daemon = StarkValidator::new();
            assert!(daemon.register(r.policy.clone()).is_err());
            assert!(check(&daemon, &r.policy.wardens).is_err(), "unregistered");
            let current = under(&r.policy, PROOF_SUITE);
            daemon.register(current.clone()).unwrap();
            for p in [&r.policy.wardens, &current.wardens] {
                match check(&daemon, p) {
                    Err(ValidityError::Invalid(_)) => {}
                    other => panic!("accepted under new: {other:?}"),
                }
            }
        }
    }

    /// Each legacy proof verifies for its own suite's election; a new election refuses it by
    /// its version byte, and relabelled by its caps.
    #[test]
    fn a_legacy_proof_verifies_for_its_suite_and_is_refused_for_a_new_election() {
        for (r, version) in recorded().into_iter().zip(LEGACY_PROOF_VERSIONS) {
            let legacy = ElectionCircuit::new(r.policy.clone()).unwrap();
            legacy.verify(&r.package, WEIGHT, r.proof).unwrap();
            let current = ElectionCircuit::new(under(&r.policy, PROOF_SUITE)).unwrap();
            let res = current.verify(&r.package, WEIGHT, r.proof);
            assert!(
                matches!(res, Err(VerifyError::Wire(WireError::Version(v))) if v == version),
                "{res:?}"
            );
            let mut relabelled = r.proof.to_vec();
            relabelled[0] = PROOF_VERSION;
            let res = current.verify(&r.package, WEIGHT, &relabelled);
            assert!(
                matches!(res, Err(VerifyError::Wire(WireError::Cap(n))) if n == r.cap),
                "{res:?}"
            );
            let res = legacy.verify(&r.package, WEIGHT, &relabelled);
            assert!(
                matches!(
                    res,
                    Err(VerifyError::Wire(WireError::Version(PROOF_VERSION)))
                ),
                "{res:?}"
            );
        }
    }

    /// An election of each earlier suite sharing a ballot version with another (`0xB6 0xC5`,
    /// `0xB6 0xC6`): only the auditing validator registers it, its circuit proves nothing, and a
    /// proof for the same election under the current suite fails, its rules being in the digest.
    #[test]
    fn a_b6_election_is_audited_but_never_proved() {
        let f = fixture(3, 2, mode(2, false, false), 100, 4, 7);
        let (_, pkg, w) = f.ballot(0, &[1, 2], 1, &mut StdRng::seed_from_u64(2));
        let cfg = ProverConfig::from_os().unwrap();
        let bytes = ElectionCircuit::new(f.policy.clone())
            .unwrap()
            .prove(&cfg, &pkg, &w, 1)
            .unwrap();
        for (suite, c) in [
            (LEGACY_PROOF_SUITES[1], 0xC5),
            (LEGACY_PROOF_SUITES[2], 0xC6),
        ] {
            let b6 = under(&f.policy, suite);
            assert_eq!(b6.suite(), [LEGACY_PROOF_VERSIONS[1], c]);
            let res = StarkValidator::new().register(b6.clone());
            assert!(matches!(res, Err(CircuitError::Suite)), "{res:?}");
            let auditor = StarkValidator::auditing();
            auditor.register(b6.clone()).unwrap();
            let res = auditor.check(&b6.wardens, &pkg, 1, Some(&bytes));
            assert!(matches!(res, Err(ValidityError::Invalid(_))), "{res:?}");
            let circuit = ElectionCircuit::new(b6).unwrap();
            assert!(circuit.verify(&pkg, 1, &bytes).is_err());
            let res = circuit.prove(&cfg, &pkg, &w, 1);
            assert!(matches!(res, Err(ProveError::LegacySuite)), "{res:?}");
        }
    }

    /// A circuit of a legacy suite refuses to prove before any witness work; the current one
    /// makes `PROOF_VERSION` proofs only.
    #[test]
    fn the_prover_never_makes_a_legacy_proof() {
        let f = fixture(3, 2, mode(2, false, false), 100, 4, 7);
        let (_, pkg, w) = f.ballot(0, &[1, 2], 1, &mut StdRng::seed_from_u64(1));
        let cfg = ProverConfig::from_os().unwrap();
        let current = ElectionCircuit::new(f.policy.clone()).unwrap();
        let bytes = current.prove(&cfg, &pkg, &w, 1).unwrap();
        assert_eq!(bytes[0], PROOF_VERSION);
        for suite in LEGACY_PROOF_SUITES {
            let legacy = ElectionCircuit::new(under(&f.policy, suite)).unwrap();
            let res = legacy.prove(&cfg, &pkg, &w, 1);
            assert!(matches!(res, Err(ProveError::LegacySuite)), "{res:?}");
            let res = legacy.verify(&pkg, 1, &bytes);
            if suite[0] == PROOF_VERSION {
                // Same statement and profile: the rules in the statement refuse it.
                assert!(res.is_err(), "{suite:02x?}");
            } else {
                assert!(
                    matches!(
                        res,
                        Err(VerifyError::Wire(WireError::Version(PROOF_VERSION)))
                    ),
                    "{res:?}"
                );
            }
        }
    }

    /// The `0xB7 0xC7` recording shares the current ballot version, so only its signed rules tell
    /// the suites apart: the auditor verifies it under its own suite, a daemon refuses the suite,
    /// and the election under the current suite refuses the proof, its rules being in the digest.
    #[test]
    fn the_b7c7_fixture_verifies_under_its_own_suite_only() {
        let r = recorded_of(
            [
                include_bytes!("fixtures/b7c7.params"),
                include_bytes!("fixtures/b7c7.policy"),
                include_bytes!("fixtures/b7c7.package"),
                include_bytes!("fixtures/b7c7.proof"),
            ],
            16,
        );
        assert_eq!(r.policy.suite(), LEGACY_PROOF_SUITES[3]);
        assert_eq!(r.proof[0], PROOF_VERSION);
        let auditor = StarkValidator::auditing();
        auditor.register(r.policy.clone()).unwrap();
        let check =
            |p: &ElectionParams, proof: &[u8]| auditor.check(p, &r.package, WEIGHT, Some(proof));
        assert_eq!(check(&r.policy.wardens, r.proof), Ok(()));
        let mut tampered = r.proof.to_vec();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 1;
        let res = check(&r.policy.wardens, &tampered);
        assert!(matches!(res, Err(ValidityError::Invalid(_))), "{res:?}");
        ElectionCircuit::new(r.policy.clone())
            .unwrap()
            .verify(&r.package, WEIGHT, r.proof)
            .unwrap();

        let daemon = StarkValidator::new();
        let res = daemon.register(r.policy.clone());
        assert!(matches!(res, Err(CircuitError::Suite)), "{res:?}");
        let current = under(&r.policy, PROOF_SUITE);
        let res = ElectionCircuit::new(current.clone())
            .unwrap()
            .verify(&r.package, WEIGHT, r.proof);
        assert!(res.is_err(), "the current suite's election took it");
        daemon.register(current.clone()).unwrap();
        let res = daemon.check(&current.wardens, &r.package, WEIGHT, Some(r.proof));
        assert!(matches!(res, Err(ValidityError::Invalid(_))), "{res:?}");
    }
}
