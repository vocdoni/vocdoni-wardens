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
use wardens_protocol::package::{
    Package, PackageWitness, build_package_with_witness, parse_package,
};
use wardens_protocol::params::{
    ElectionParams, FLAG_ALLOW_THETA_ONE, TrustedWardens, census_root, compute_election_id,
    voter_id, warden_id,
};

use crate::mode::BallotMode;
use crate::packing::wardens_shape;
use crate::params::{Level, StarkElectionParams};

pub struct Fixture {
    pub policy: StarkElectionParams,
    pub keys: VerifiedKeySet,
    pub voters: Vec<UserSigningKey>,
    pub csp: Issuer<MemoryStore>,
    pub trusted: TrustedWardens,
    /// `rho_i` of warden i+1, for [`Fixture::decaps_key`].
    pub seeds: Vec<KemSeed>,
    pub organizer: UserSigningKey,
}

type Key = (u8, u8, BallotMode, u64, usize, Level, u64);

/// One fixture per argument tuple, built once per test binary and shared.
pub fn fixture(
    nu: u8,
    theta: u8,
    mode: BallotMode,
    max_weight: u64,
    n_voters: usize,
    level: Level,
    seed: u64,
) -> Arc<Fixture> {
    static CACHE: OnceLock<Mutex<HashMap<Key, Arc<Fixture>>>> = OnceLock::new();
    let key = (nu, theta, mode, max_weight, n_voters, level, seed);
    let mut cache = CACHE
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    cache
        .entry(key)
        .or_insert_with(|| Arc::new(build(nu, theta, mode, max_weight, n_voters, level, seed)))
        .clone()
}

fn build(
    nu: u8,
    theta: u8,
    mode: BallotMode,
    max_weight: u64,
    n_voters: usize,
    level: Level,
    seed: u64,
) -> Fixture {
    let mut rng = StdRng::seed_from_u64(seed);
    let organizer = UserSigningKey::generate(&mut rng);
    let voters: Vec<UserSigningKey> = (0..n_voters)
        .map(|_| UserSigningKey::generate(&mut rng))
        .collect();
    let mut census: Vec<VoterId> = voters
        .iter()
        .map(|v| voter_id(v.public_key().as_bytes()))
        .collect();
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
        version: 1,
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
    let policy = StarkElectionParams::new(params, csp.public_key(), mode, max_weight, level)
        .expect("fixture policy");
    Fixture {
        policy,
        keys,
        voters,
        csp,
        trusted,
        seeds,
        organizer,
    }
}

impl Fixture {
    pub fn voter_id(&self, voter: usize) -> VoterId {
        voter_id(self.voters[voter].public_key().as_bytes())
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
    /// the package with its witness.
    pub fn ballot(
        &self,
        voter: usize,
        votes: &[u64],
        weight: u64,
        rng: &mut StdRng,
    ) -> (Vec<u8>, Package, PackageWitness) {
        let lanes = self
            .policy
            .packing()
            .pack(&self.policy.mode, votes, weight)
            .expect("pack");
        let (bytes, witness) =
            build_package_with_witness(&self.keys, &self.voter_id(voter), &lanes, rng)
                .expect("package");
        let pkg = parse_package(&self.policy.wardens, &bytes).expect("parse");
        (bytes, pkg, witness)
    }
}

#[cfg(test)]
mod tests {
    use wardens_crypto::reconstruct;
    use wardens_protocol::package::open_share;

    use super::*;
    use crate::mode::check_ballot;
    use crate::public::{
        PV_E, PV_EID, PV_NONCE, PV_VOTER_ID, num_public_values, public_values, pv_h, words_le,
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
        fixture(5, 3, mode(), 1 << 20, 4, Level::L2, 1)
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
            assert_eq!(witness.coeffs[l][0].value(), *lane);
        }
        let back = f
            .policy
            .packing()
            .unpack_ballot(&f.policy.mode, &lanes, 5)
            .unwrap();
        assert_eq!(back, votes);
        let round = decode_witness(&encode_witness(&witness)).unwrap();
        assert_eq!(round.nonce, witness.nonce);
        assert_eq!(round.keys.len(), 5);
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
        let (_, pkg, _) = f.ballot(1, &[1, 2, 3, 4], 2, &mut rng);
        let pv = public_values(&f.policy, &pkg, Some(2)).unwrap();
        assert_eq!(pv.len(), num_public_values(5, 2, Level::L2));
        assert_eq!(pv.len(), 8 + 96 + 10 + 40 + 1);
        assert_eq!(pv[..8], words_le(&f.policy.digest()));
        assert_eq!(pv[PV_EID], u64::from(pkg.election_id[0]));
        assert_eq!(pv[PV_VOTER_ID + 31], u64::from(pkg.voter_id[31]));
        assert_eq!(pv[PV_NONCE], u64::from(pkg.nonce[0]));
        assert_eq!(pv[PV_E + 3], pkg.e[3].value());
        assert_eq!(pv[pv_h(5, 2) + 8 * 4..pv_h(5, 2) + 40], words_le(&pkg.h[4]));
        assert_eq!(pv[pv.len() - 1], 2);
        use crate::public::LayoutError as E;
        assert_eq!(public_values(&f.policy, &pkg, None), Err(E::Weight));
        assert_eq!(public_values(&f.policy, &pkg, Some(0)), Err(E::Weight));
        assert_eq!(
            public_values(&f.policy, &pkg, Some((1 << 20) + 1)),
            Err(E::Weight)
        );
        let mut l0 = f.policy.clone();
        l0.level = Level::L0;
        assert_eq!(public_values(&l0, &pkg, Some(2)), Err(E::Weight));
        assert_eq!(public_values(&l0, &pkg, None).unwrap().len(), 154);
        let mut other = pkg.clone();
        other.election_id[0] ^= 1;
        assert_eq!(
            public_values(&f.policy, &other, Some(2)),
            Err(E::WrongElection)
        );
        let mut short = pkg.clone();
        short.e.pop();
        assert_eq!(public_values(&f.policy, &short, Some(2)), Err(E::ECount));
        let mut few = pkg;
        few.h.pop();
        assert_eq!(public_values(&f.policy, &few, Some(2)), Err(E::HCount));
    }
}
