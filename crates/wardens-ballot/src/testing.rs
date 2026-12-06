//! Test fixtures for the ballot statement: an offline election with a real key ceremony, a CSP
//! and voters, like the wardens-protocol tests' `fixture()`. Test code only; it panics freely.
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use csp::{Allowlist, Credential, CspSigningKey, Issuer, MemoryStore};
use rand::SeedableRng;
use rand::rngs::StdRng;
use wardens_crypto::{KemDecapsKey, KemSeed, UserSigningKey, WardenSigningKey};
use wardens_protocol::VoterId;
use wardens_protocol::ceremony::{ElectionKeySet, VerifiedKeySet, WardenElectionKey};
use wardens_protocol::package::{Package, build_package_with_witness, parse_package};
use wardens_protocol::params::{
    ElectionParams, FLAG_ALLOW_THETA_ONE, PARAMS_VERSION, TrustedWardens, census_root,
    compute_election_id, warden_id,
};

use crate::handle::{HandleSecret, handle, voter_id_from_secret};
use crate::mode::BallotMode;
use crate::packing::wardens_shape;
use crate::params::{Level, StarkElectionParams};
use crate::witness::VoterWitness;

pub struct Fixture {
    pub policy: StarkElectionParams,
    pub keys: VerifiedKeySet,
    /// Envelope signing keys.
    pub voters: Vec<UserSigningKey>,
    /// Enrolment secrets `sk_v`; the census holds their voter_ids.
    pub secrets: Vec<[u8; 32]>,
    pub csp: Issuer<MemoryStore>,
    pub trusted: TrustedWardens,
    /// `rho_i` of warden i+1, for [`Fixture::decaps_key`].
    pub seeds: Vec<KemSeed>,
    pub organizer: UserSigningKey,
}

type Key = (u8, u8, BallotMode, u64, usize, u64);

/// One fixture per argument tuple, built once per test binary and shared.
pub fn fixture(
    nu: u8,
    theta: u8,
    mode: BallotMode,
    max_weight: u64,
    n_voters: usize,
    seed: u64,
) -> Arc<Fixture> {
    static CACHE: OnceLock<Mutex<HashMap<Key, Arc<Fixture>>>> = OnceLock::new();
    let key = (nu, theta, mode, max_weight, n_voters, seed);
    let mut cache = CACHE
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    cache
        .entry(key)
        .or_insert_with(|| Arc::new(build(nu, theta, mode, max_weight, n_voters, seed)))
        .clone()
}

fn build(
    nu: u8,
    theta: u8,
    mode: BallotMode,
    max_weight: u64,
    n_voters: usize,
    seed: u64,
) -> Fixture {
    let mut rng = StdRng::seed_from_u64(seed);
    let organizer = UserSigningKey::generate(&mut rng);
    let voters: Vec<UserSigningKey> = (0..n_voters)
        .map(|_| UserSigningKey::generate(&mut rng))
        .collect();
    let secrets: Vec<[u8; 32]> = (0..n_voters)
        .map(|_| {
            let mut sk = [0u8; 32];
            rand::Rng::fill_bytes(&mut rng, &mut sk);
            sk
        })
        .collect();
    let mut census: Vec<VoterId> = secrets.iter().map(voter_id_from_secret).collect();
    census.sort_unstable();
    let census_size = u32::try_from(n_voters).expect("census size");
    let (num_fields, max_value) =
        wardens_shape(&mode, max_weight, census_size).expect("fixture policy");
    let wardens: Vec<WardenSigningKey> = (0..nu)
        .map(|_| WardenSigningKey::generate(&mut rng))
        .collect();
    let trusted = TrustedWardens::from_public_keys(wardens.iter().map(|w| w.public_key()))
        .expect("distinct warden keys");
    let organizer_pk = organizer.public_key().as_bytes().to_vec();
    let mut organizer_nonce = [0u8; 32];
    rand::Rng::fill_bytes(&mut rng, &mut organizer_nonce);
    let params = ElectionParams {
        version: PARAMS_VERSION,
        election_id: compute_election_id(&organizer_pk, &organizer_nonce),
        organizer_nonce,
        nu,
        theta,
        quorum_q: theta,
        num_fields,
        max_value,
        start: 1_000,
        end: 2_000,
        flags: if theta == 1 { FLAG_ALLOW_THETA_ONE } else { 0 },
        organizer_pk,
        census_root: census_root(&census).expect("census"),
        census_size,
        committee: wardens.iter().map(|w| warden_id(&w.public_key())).collect(),
        revotes: Default::default(),
    };
    let seeds: Vec<KemSeed> = (0..nu).map(|_| KemSeed::generate(&mut rng)).collect();
    let keys = seeds
        .iter()
        .zip(&wardens)
        .zip(1..=nu)
        .map(|((s, w), i)| {
            WardenElectionKey::create(&params, i, s, w, &mut rng).expect("warden key")
        })
        .collect();
    let keys = ElectionKeySet {
        params: params.clone(),
        keys,
    }
    .verify(&trusted, None)
    .expect("key set");
    let mut csp_seed = [0u8; 32];
    rand::Rng::fill_bytes(&mut rng, &mut csp_seed);
    let csp = Issuer::new(CspSigningKey::from_seed(&csp_seed), MemoryStore::new());
    let policy = StarkElectionParams::new(params, csp.public_key(), mode, max_weight, Level::L0)
        .expect("fixture policy");
    Fixture {
        policy,
        keys,
        voters,
        secrets,
        csp,
        trusted,
        seeds,
        organizer,
    }
}

impl Fixture {
    /// `voter_id` of the voter's enrolment secret.
    pub fn voter_id(&self, voter: usize) -> VoterId {
        voter_id_from_secret(&self.secrets[voter])
    }

    /// The voter's enrolment secret with `rho`.
    pub fn secret(&self, voter: usize, rho: [u8; 32]) -> HandleSecret {
        HandleSecret {
            sk_v: self.secrets[voter],
            rho,
        }
    }

    /// `dk` of warden `index` (1-based).
    pub fn decaps_key(&self, index: u8) -> KemDecapsKey {
        KemDecapsKey::from_seed(&self.seeds[usize::from(index) - 1])
    }

    /// `Issuer::issue` through a one-line Allowlist `"voter-<i>-w<weight>,<weight>"`: the
    /// identity includes the weight, so each (voter, weight) pair is its own binding (F7).
    pub fn credential(&self, voter: usize, weight: u64) -> Credential {
        let eid = self.policy.wardens.election_id;
        let identity = format!("voter-{voter}-w{weight}");
        let allow = Allowlist::from_csv(eid, &format!("{identity},{weight}\n")).expect("allowlist");
        let c = self
            .csp
            .issue(&allow, &eid, &identity, &self.voter_id(voter))
            .expect("credential");
        assert_eq!(c.weight, weight, "credential weight");
        c
    }

    /// Packs `votes` (no ballot-rule check, so negative tests can build bad ballots) and builds
    /// the package of a fresh handle with its witness.
    pub fn ballot(
        &self,
        voter: usize,
        votes: &[u64],
        weight: u64,
        rng: &mut StdRng,
    ) -> (Vec<u8>, Package, VoterWitness) {
        let lanes = self
            .policy
            .packing()
            .pack(&self.policy.mode, votes, weight)
            .expect("pack");
        let mut rho = [0u8; 32];
        rand::Rng::fill_bytes(rng, &mut rho);
        let eid = self.policy.wardens.election_id;
        let t = handle(&eid, &self.voter_id(voter), &rho);
        let (bytes, package) =
            build_package_with_witness(&self.keys, &t, &lanes, rng).expect("package");
        let pkg = parse_package(&self.policy.wardens, &bytes).expect("parse");
        let handle = self.secret(voter, rho);
        (bytes, pkg, VoterWitness { package, handle })
    }
}

#[cfg(test)]
mod tests {
    use wardens_crypto::reconstruct;
    use wardens_protocol::package::{open_share, pkg_digest};

    use super::*;
    use crate::mode::check_ballot;
    use crate::public::{
        PV_CTX, PV_E, PV_EID, PV_HANDLE, PV_NONCE, PV_PKG_DIGEST, num_public_values, package_bytes,
        public_values, pv_h, words_le,
    };
    use crate::witness::{decode_witness, encode_witness};

    /// n = 4, B = 26, k = 2, L = 2 at 4 voters.
    fn mode() -> BallotMode {
        BallotMode {
            num_fields: 4,
            min_value: 0,
            max_value: 15,
            unique_values: false,
            cost_exponent: 1,
            max_value_sum: 30,
            min_value_sum: 0,
            cost_from_weight: false,
            weighted: true,
        }
    }

    fn fx() -> Arc<Fixture> {
        fixture(5, 3, mode(), 1 << 20, 4, 1)
    }

    #[test]
    fn fixture_is_cached_and_valid() {
        let f = fx();
        assert!(Arc::ptr_eq(&f, &fx()));
        assert_eq!(f.policy.packing().lanes, 2);
        assert_eq!(f.policy.validate(), Ok(()));
        // wardens_shape keeps the wardens tally bound max_value · census_size < p.
        assert_eq!(f.policy.wardens.validate(&f.trusted, None), Ok(()));
    }

    #[test]
    fn package_opens_for_every_warden_and_reconstructs_the_lanes() {
        let f = fx();
        let mut rng = StdRng::seed_from_u64(9);
        let votes = [3, 0, 15, 7];
        assert_eq!(
            check_ballot(&f.policy.mode, &votes, 5, f.policy.max_weight),
            Ok(25)
        );
        let (_, pkg, witness) = f.ballot(2, &votes, 5, &mut rng);
        let lanes = f.policy.packing().pack(&f.policy.mode, &votes, 5).unwrap();
        let shares: Vec<_> = (1..=f.policy.wardens.nu)
            .map(|i| open_share(&f.policy.wardens, i, &f.decaps_key(i), &pkg).expect("open"))
            .collect();
        for (l, lane) in lanes.iter().enumerate() {
            let points: Vec<_> = (1..=3u8)
                .map(|i| (i, shares[usize::from(i) - 1][l]))
                .collect();
            assert_eq!(reconstruct(&points).unwrap().value(), *lane);
            assert_eq!(witness.package.coeffs[l][0].value(), *lane);
        }
        let back = f
            .policy
            .packing()
            .unpack_ballot(&f.policy.mode, &lanes, 5)
            .unwrap();
        assert_eq!(back, votes);
        let round = decode_witness(&encode_witness(&witness)).unwrap();
        assert_eq!(round.package.nonce, witness.package.nonce);
        assert_eq!(round.package.keys.len(), 5);
        assert_eq!(round.handle.rho, witness.handle.rho);
    }

    #[test]
    fn credential_carries_the_requested_weight() {
        let f = fx();
        let eid = f.policy.wardens.election_id;
        let pk = f.policy.csp_pk.clone();
        for w in [1, 7, 1] {
            let c = f.credential(0, w);
            assert_eq!(c.verify(&pk, &eid, &f.voter_id(0)), Ok(w));
        }
    }

    #[test]
    fn public_values_layout() {
        let f = fx();
        let mut rng = StdRng::seed_from_u64(10);
        let (bytes, pkg, witness) = f.ballot(1, &[1, 2, 3, 4], 2, &mut rng);
        let pv = public_values(&f.policy, &pkg).unwrap();
        assert_eq!(pv.len(), num_public_values(5, 2));
        assert_eq!(pv.len(), 8 + 96 + 8 + 8 + 10 + 40);
        assert_eq!(pv_h(5, 2), 130);
        let ctx = wardens_crypto::ballot_ctx(&pkg.election_id, &pkg.handle, &pkg.nonce);
        assert_eq!(pv[PV_CTX..PV_CTX + 8], words_le(&ctx));
        assert_eq!(PV_CTX + 8, PV_PKG_DIGEST);
        // The digest the hub computes over the builder's bytes.
        assert_eq!(pv[PV_PKG_DIGEST..PV_E], words_le(&pkg_digest(&bytes)));
        assert_eq!(PV_PKG_DIGEST + 8, PV_E);
        assert_eq!(pv[..8], words_le(&f.policy.digest()));
        assert_eq!(pv[PV_EID], u64::from(pkg.election_id[0]));
        // The identity field is the handle of voter 1's secret and the witness's rho.
        let t = witness.handle.handle(&pkg.election_id);
        assert_eq!(
            (t, witness.handle.voter_id()),
            (pkg.handle, f.voter_id(1))
        );
        assert_eq!(pv[PV_HANDLE + 31], u64::from(t[31]));
        assert_eq!(pv[PV_NONCE], u64::from(pkg.nonce[0]));
        assert_eq!(pv[PV_E + 3], pkg.e[3].value());
        assert_eq!(pv[pv_h(5, 2) + 8 * 4..pv_h(5, 2) + 40], words_le(&pkg.h[4]));
        use crate::public::LayoutError as E;
        let mut other = pkg.clone();
        other.election_id[0] ^= 1;
        assert_eq!(public_values(&f.policy, &other), Err(E::WrongElection));
        let mut short = pkg.clone();
        short.e.pop();
        assert_eq!(public_values(&f.policy, &short), Err(E::ECount));
        let mut few = pkg.clone();
        few.h.pop();
        assert_eq!(public_values(&f.policy, &few), Err(E::HCount));
        let mut few = pkg;
        few.cts.pop();
        assert_eq!(public_values(&f.policy, &few), Err(E::CtCount));
    }

    /// `package_bytes` mirrors the wardens wire format: both round trips hold on builder output.
    #[test]
    fn package_bytes_round_trip_builder_packages() {
        let shapes = [
            (fx(), [1, 2, 3, 4]),
            (fixture(3, 2, mode(), 1 << 20, 4, 2), [15, 0, 0, 15]),
        ];
        for (f, votes) in shapes {
            for (voter, seed) in [(0, 20), (3, 21)] {
                let mut rng = StdRng::seed_from_u64(seed);
                let (bytes, pkg, _) = f.ballot(voter, &votes, 1, &mut rng);
                let enc = package_bytes(&pkg);
                assert_eq!(enc, bytes, "encode(parse(b)) == b");
                assert_eq!(parse_package(&f.policy.wardens, &enc).unwrap(), pkg);
            }
        }
    }
}
