//! Policy parameters and digests.
use serde::{Deserialize, Serialize};
use wardens_crypto::lattice::profile_bytes;
use wardens_protocol::error::DecodeError;
use wardens_protocol::params::{CensusEntry, ElectionParams, MAX_NU, PARAMS_VERSION};

use crate::mode::BallotMode;
use crate::packing::{MAX_LANES, Packing};

/// derive-key context of `params_digest`.
pub const PARAMS_DIGEST_CONTEXT: &str = "vocdoni-wardens-stark v1 params";
/// First byte of the `params_digest` input.
pub const PARAMS_ENCODING_VERSION: u8 = 0x04;
/// First field of the policy bytes.
pub const POLICY_VERSION: u8 = 0x03;
/// Upper bound on policy bytes, checked before decoding.
pub const MAX_POLICY_LEN: usize = 8192;
/// derive-key context of `ballot_rules`.
pub const RULES_CONTEXT: &str = "vocdoni-wardens-stark v1 ballot rules";
/// First byte of the `ballot_rules` input.
pub const RULES_ENCODING_VERSION: u8 = 0x02;
/// Version bytes of the ballot and complaint proofs, each asserted equal in its crate: they fix
/// the statements and the FRI profile, so the rules name the verifiers an election needs.
pub const PROOF_SUITE: [u8; 2] = [0xB7, 0xC6];
/// Suites of earlier elections: their proofs are verified, never made, and no new election
/// takes them (`StarkValidator::new` refuses them, `StarkValidator::auditing` registers them).
pub const LEGACY_PROOF_SUITES: [[u8; 2]; 4] =
    [[0xB5, 0xC5], [0xB6, 0xC5], [0xB6, 0xC6], [0xB7, 0xC7]];

/// Why a policy is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    #[error("num_fields must be 1..=64")]
    NumFields,
    #[error("cost_exponent must be 1..=3")]
    CostExponent,
    #[error("max_value must be 1..2^20")]
    MaxValue,
    #[error("min_value above max_value")]
    MinValue,
    #[error("unique_values needs num_fields <= 32")]
    UniqueFields,
    #[error("unique_values with more fields than allowed values")]
    UniqueUnsatisfiable,
    #[error("num_fields · max_value^cost_exponent reaches 2^62")]
    CostBound,
    #[error("max_value_sum or min_value_sum reaches 2^62")]
    SumBound,
    #[error("max_value_sum must be >= 1 unless cost_from_weight")]
    MaxValueSum,
    #[error("weighted and cost_from_weight are exclusive")]
    WeightedCostFromWeight,
    #[error("max_weight must be 1..=MAX_CENSUS_WEIGHT")]
    MaxWeight,
    #[error("voter cap must be 1..=MAX_CENSUS")]
    VoterCap,
    #[error("the tally bound needs more than 63 bits per slot")]
    Packing,
    #[error("the packing needs more than 24 lanes")]
    Lanes,
    #[error("wardens params of another version (another lattice profile)")]
    ParamsVersion,
    #[error("nu must be 1..=16")]
    Nu,
    #[error("theta must be 1..=nu")]
    Theta,
    #[error("wardens num_fields is not the lane count")]
    WardensNumFields,
    #[error("wardens max_value is not the lane maximum")]
    WardensMaxValue,
    #[error("stored packing differs from the derived one")]
    PackingMismatch,
    #[error("census does not match the params' census root and size")]
    Census,
    #[error("a census weight is above max_weight")]
    CensusWeight,
    #[error("the params' ballot_rules is not the digest of this policy's rules")]
    BallotRules,
    #[error("malformed policy bytes")]
    Decode,
    #[error("no ballot can meet the cost bounds")]
    CostUnsatisfiable,
    #[error("a census weight is below the cost of every ballot (cost_from_weight)")]
    CensusBelowCost,
    #[error("the policy's wardens params are not the election's signed params")]
    SignedParams,
}

/// The election policy: wardens params, ballot mode and weight bound. `packing` is derived by
/// [`StarkElectionParams::new`] and rechecked by `validate`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StarkElectionParams {
    pub wardens: ElectionParams,
    pub mode: BallotMode,
    pub max_weight: u64,
    packing: Packing,
    /// The suite whose rules digest is the params' `ballot_rules`.
    suite: [u8; 2],
}

/// Wire mirror of the policy; postcard-encoded.
#[derive(Serialize, Deserialize)]
struct PolicyWire {
    version: u8,
    wardens: Vec<u8>,
    mode: BallotMode,
    max_weight: u64,
}

impl StarkElectionParams {
    pub fn new(
        wardens: ElectionParams,
        mode: BallotMode,
        max_weight: u64,
    ) -> Result<Self, PolicyError> {
        let packing = Packing::derive(&mode, max_weight, wardens.voter_cap())?;
        let suite = (LEGACY_PROOF_SUITES.into_iter())
            .find(|&s| rules_digest_for(s, &mode, max_weight, packing) == wardens.ballot_rules)
            .unwrap_or(PROOF_SUITE);
        let p = StarkElectionParams {
            wardens,
            mode,
            max_weight,
            packing,
            suite,
        };
        p.validate()?;
        Ok(p)
    }

    pub fn packing(&self) -> Packing {
        self.packing
    }

    /// [`PROOF_SUITE`], or the legacy suite an earlier election's `ballot_rules` name.
    pub fn suite(&self) -> [u8; 2] {
        self.suite
    }

    /// Mode bounds, packing (recomputed and compared), the params version, ν/θ, the lane count,
    /// the wardens shape and that the params' `ballot_rules` is
    /// [`StarkElectionParams::rules_digest`].
    pub fn validate(&self) -> Result<(), PolicyError> {
        let packing = Packing::derive(&self.mode, self.max_weight, self.wardens.voter_cap())?;
        if packing != self.packing {
            return Err(PolicyError::PackingMismatch);
        }
        if self.wardens.version != PARAMS_VERSION {
            return Err(PolicyError::ParamsVersion);
        }
        if self.wardens.nu == 0 || self.wardens.nu > MAX_NU {
            return Err(PolicyError::Nu);
        }
        if self.wardens.theta == 0 || self.wardens.theta > self.wardens.nu {
            return Err(PolicyError::Theta);
        }
        if packing.lanes > MAX_LANES {
            return Err(PolicyError::Lanes);
        }
        if self.wardens.num_fields != packing.lanes {
            return Err(PolicyError::WardensNumFields);
        }
        let lane_max = packing.lane_max(Packing::slot_max(&self.mode, self.max_weight));
        if self.wardens.max_value != lane_max {
            return Err(PolicyError::WardensMaxValue);
        }
        let known = self.suite == PROOF_SUITE || LEGACY_PROOF_SUITES.contains(&self.suite);
        if !known || self.wardens.ballot_rules != self.rules_digest() {
            return Err(PolicyError::BallotRules);
        }
        Ok(())
    }

    /// [`rules_digest_for`] of this policy and its suite: what the organizer-signed params
    /// must carry.
    pub fn rules_digest(&self) -> [u8; 32] {
        rules_digest_for(self.suite, &self.mode, self.max_weight, self.packing)
    }

    /// The organizer's check of the census it signs: it matches the params (wardens
    /// `check_census`), no weight is above `max_weight`, a weight no ballot proof can carry, and
    /// with `cost_from_weight` none is below the cost of the cheapest ballot (that voter could
    /// cast none).
    pub fn check_census(&self, census: &[CensusEntry]) -> Result<(), PolicyError> {
        (self.wardens.check_census(census)).map_err(|_| PolicyError::Census)?;
        if census.iter().any(|e| e.weight > self.max_weight) {
            return Err(PolicyError::CensusWeight);
        }
        if let Some(floor) = self.mode.min_weight_to_vote()
            && census.iter().any(|e| u128::from(e.weight) < floor)
        {
            return Err(PolicyError::CensusBelowCost);
        }
        Ok(())
    }

    /// `params_digest = blake3::derive_key(PARAMS_DIGEST_CONTEXT, enc)`.
    pub fn digest(&self) -> [u8; 32] {
        blake3::derive_key(PARAMS_DIGEST_CONTEXT, &self.digest_input())
    }

    /// `enc = 0x04 || u32 LE len || wardens.canonical() || rules`, with `rules` as in
    /// [`push_rules`].
    fn digest_input(&self) -> Vec<u8> {
        let wardens = self.wardens.canonical();
        let mut enc = Vec::with_capacity(1 + 4 + wardens.len() + 1 + 40 + 5);
        enc.push(PARAMS_ENCODING_VERSION);
        enc.extend_from_slice(
            &u32::try_from(wardens.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        enc.extend_from_slice(&wardens);
        push_rules(&mut enc, &self.mode, self.max_weight, self.packing);
        enc
    }

    /// Policy bytes for voters and the WASM prover (postcard of a private mirror).
    pub fn encode(&self) -> Vec<u8> {
        let wire = PolicyWire {
            version: POLICY_VERSION,
            wardens: self.wardens.canonical(),
            mode: self.mode,
            max_weight: self.max_weight,
        };
        postcard::to_allocvec(&wire).unwrap_or_default()
    }

    /// Strict inverse of [`StarkElectionParams::encode`]: size cap, no trailing bytes, canonical
    /// re-encoding, then `new` (derive + validate).
    pub fn decode(bytes: &[u8]) -> Result<Self, PolicyError> {
        if bytes.len() > MAX_POLICY_LEN {
            return Err(PolicyError::Decode);
        }
        let (wire, rest): (PolicyWire, &[u8]) =
            postcard::take_from_bytes(bytes).map_err(|_| PolicyError::Decode)?;
        if !rest.is_empty() || wire.version != POLICY_VERSION {
            return Err(PolicyError::Decode);
        }
        // Params of another version are named as such, as `validate` names them.
        let wardens = ElectionParams::decode_canonical(&wire.wardens).map_err(|e| match e {
            DecodeError::InvalidValue("version") => PolicyError::ParamsVersion,
            _ => PolicyError::Decode,
        })?;
        let p = StarkElectionParams::new(wardens, wire.mode, wire.max_weight)?;
        if p.encode() != bytes {
            return Err(PolicyError::Decode);
        }
        Ok(p)
    }
}

/// Appends `n || min_value, max_value, max_value_sum, min_value_sum, max_weight (u64 LE) || e ||
/// flags || B || k || L`.
fn push_rules(enc: &mut Vec<u8>, m: &BallotMode, max_weight: u64, packing: Packing) {
    enc.push(m.num_fields);
    for v in [
        m.min_value,
        m.max_value,
        m.max_value_sum,
        m.min_value_sum,
        max_weight,
    ] {
        enc.extend_from_slice(&v.to_le_bytes());
    }
    enc.push(m.cost_exponent);
    enc.push(
        u8::from(m.unique_values)
            | (u8::from(m.cost_from_weight) << 1)
            | (u8::from(m.weighted) << 2),
    );
    enc.extend_from_slice(&[packing.bits, packing.slots, packing.lanes]);
}

/// `blake3::derive_key(RULES_CONTEXT, 0x02 || suite || rules || profile)`, rules as in
/// [`push_rules`], profile the 40 bytes of the lattice parameters (`lattice::profile_bytes`).
pub fn rules_digest_for(
    suite: [u8; 2],
    mode: &BallotMode,
    max_weight: u64,
    packing: Packing,
) -> [u8; 32] {
    let profile = profile_bytes();
    let mut enc = Vec::with_capacity(1 + suite.len() + 1 + 40 + 5 + profile.len());
    enc.push(RULES_ENCODING_VERSION);
    enc.extend_from_slice(&suite);
    push_rules(&mut enc, mode, max_weight, packing);
    enc.extend_from_slice(&profile);
    blake3::derive_key(RULES_CONTEXT, &enc)
}

/// The `ballot_rules` the organizer signs in `ElectionParams` for this mode, weight bound and
/// voter cap, under [`PROOF_SUITE`]. It leaves the params out, which carry it.
pub fn ballot_rules(
    mode: &BallotMode,
    max_weight: u64,
    voter_cap: u32,
) -> Result<[u8; 32], PolicyError> {
    let packing = Packing::derive(mode, max_weight, voter_cap)?;
    Ok(rules_digest_for(PROOF_SUITE, mode, max_weight, packing))
}

#[cfg(test)]
mod tests {
    use wardens_crypto::UserSigningKey;
    use wardens_protocol::params::{
        Eligibility, FLAG_VERIFIED, MAX_CENSUS, MAX_CENSUS_WEIGHT, census_root, compute_election_id,
    };

    use super::*;
    use crate::packing::wardens_shape;

    fn mode() -> BallotMode {
        BallotMode {
            num_fields: 4,
            min_value: 0,
            max_value: 15,
            unique_values: false,
            cost_exponent: 2,
            max_value_sum: 900,
            min_value_sum: 0,
            cost_from_weight: false,
            weighted: true,
        }
    }

    fn wardens(mode: &BallotMode, max_weight: u64) -> ElectionParams {
        let organizer_pk = UserSigningKey::from_seed(&[7; 32])
            .public_key()
            .as_bytes()
            .to_vec();
        let organizer_nonce = [0x42; 32];
        let (num_fields, max_value) = wardens_shape(mode, max_weight, 1000).unwrap();
        ElectionParams {
            version: PARAMS_VERSION,
            election_id: compute_election_id(&organizer_pk, &organizer_nonce),
            organizer_nonce,
            nu: 5,
            theta: 3,
            quorum_q: 3,
            num_fields,
            max_value,
            start: 1_000,
            end: 2_000,
            flags: 0,
            organizer_pk,
            eligibility: Eligibility::Census {
                root: [9; 32],
                size: 1000,
            },
            ballot_rules: ballot_rules(mode, max_weight, 1000).unwrap(),
            committee: (1..=5).map(|i| [i; 32]).collect(),
        }
    }

    fn policy() -> StarkElectionParams {
        let m = mode();
        StarkElectionParams::new(wardens(&m, 100), m, 100).unwrap()
    }

    #[test]
    fn validate_rejects_each_rule() {
        type Edit = fn(&mut StarkElectionParams);
        let cases: &[(&str, Edit, PolicyError)] = &[
            ("n = 0", |p| p.mode.num_fields = 0, PolicyError::NumFields),
            ("n = 65", |p| p.mode.num_fields = 65, PolicyError::NumFields),
            (
                "e = 0",
                |p| p.mode.cost_exponent = 0,
                PolicyError::CostExponent,
            ),
            (
                "e = 4",
                |p| p.mode.cost_exponent = 4,
                PolicyError::CostExponent,
            ),
            (
                "max_value = 0",
                |p| p.mode.max_value = 0,
                PolicyError::MaxValue,
            ),
            (
                "max_value = 2^20",
                |p| p.mode.max_value = 1 << 20,
                PolicyError::MaxValue,
            ),
            (
                "min > max",
                |p| p.mode.min_value = 16,
                PolicyError::MinValue,
            ),
            (
                // n·max^e = 2^62 exactly needs max = 2^20; 5·(2^20−1)^3 is the first value past it.
                "n · max^e >= 2^62",
                |p| {
                    p.mode.num_fields = 5;
                    p.mode.max_value = (1 << 20) - 1;
                    p.mode.cost_exponent = 3;
                },
                PolicyError::CostBound,
            ),
            (
                "max_value_sum = 2^62",
                |p| p.mode.max_value_sum = 1 << 62,
                PolicyError::SumBound,
            ),
            (
                "min_value_sum = 2^62",
                |p| p.mode.min_value_sum = 1 << 62,
                PolicyError::SumBound,
            ),
            (
                "max_value_sum = 0",
                |p| p.mode.max_value_sum = 0,
                PolicyError::MaxValueSum,
            ),
            (
                "weighted && cost_from_weight",
                |p| p.mode.cost_from_weight = true,
                PolicyError::WeightedCostFromWeight,
            ),
            (
                "max_weight = 0",
                |p| p.max_weight = 0,
                PolicyError::MaxWeight,
            ),
            (
                "max_weight = 2^32",
                |p| p.max_weight = 1 << 32,
                PolicyError::MaxWeight,
            ),
            (
                "voter cap 0",
                |p| {
                    p.wardens.eligibility = Eligibility::Census {
                        root: [0; 32],
                        size: 0,
                    }
                },
                PolicyError::VoterCap,
            ),
            (
                "k = 0",
                |p| {
                    p.mode.max_value = (1 << 20) - 1;
                    p.max_weight = MAX_CENSUS_WEIGHT;
                    p.wardens.eligibility = Eligibility::Census {
                        root: [0; 32],
                        size: 1_000_000,
                    };
                },
                PolicyError::Packing,
            ),
            (
                "L = 25",
                |p| {
                    p.mode.num_fields = 25;
                    p.max_weight = 1 << 22;
                },
                PolicyError::Lanes,
            ),
            (
                "stored packing",
                |p| p.packing.lanes = 3,
                PolicyError::PackingMismatch,
            ),
            (
                "wardens num_fields",
                |p| p.wardens.num_fields = 3,
                PolicyError::WardensNumFields,
            ),
            (
                "wardens max_value",
                |p| p.wardens.max_value += 1,
                PolicyError::WardensMaxValue,
            ),
            (
                "ballot_rules",
                |p| p.wardens.ballot_rules[31] ^= 1,
                PolicyError::BallotRules,
            ),
            (
                // Same packing and wardens shape, another cost floor: the rules differ.
                "min_value_sum",
                |p| p.mode.min_value_sum += 1,
                PolicyError::BallotRules,
            ),
        ];
        assert_eq!(policy().validate(), Ok(()));
        let mut largest = mode();
        (largest.num_fields, largest.max_value, largest.cost_exponent) = (4, (1 << 20) - 1, 3);
        assert_eq!(largest.validate(1), Ok(()), "4·(2^20−1)^3 < 2^62");
        for &(name, edit, want) in cases {
            let mut p = policy();
            edit(&mut p);
            // A changed mode changes the derived packing; restore it so the rule under test fires.
            if want != PolicyError::PackingMismatch
                && let Ok(pk) = Packing::derive(&p.mode, p.max_weight, p.wardens.voter_cap())
            {
                p.packing = pk;
            }
            assert_eq!(p.validate(), Err(want), "{name}");
        }
        for (name, edit, want) in [
            ("nu = 0", (|p| p.wardens.nu = 0) as Edit, PolicyError::Nu),
            ("nu = 17", |p| p.wardens.nu = 17, PolicyError::Nu),
            ("theta = 0", |p| p.wardens.theta = 0, PolicyError::Theta),
            ("theta > nu", |p| p.wardens.theta = 6, PolicyError::Theta),
        ] {
            let mut p = policy();
            edit(&mut p);
            assert_eq!(p.validate(), Err(want), "{name}");
        }
    }

    /// One lane per field (`B = 36`): up to 24 fields give as many lanes, 25 give more than
    /// `MAX_LANES`.
    #[test]
    fn lanes_above_24_are_refused() {
        for (n, want) in [
            (6, Ok(6)),
            (8, Ok(8)),
            (24, Ok(24)),
            (25, Err(PolicyError::Lanes)),
        ] {
            let m = BallotMode {
                num_fields: n,
                ..mode()
            };
            let max_weight = 1 << 22;
            let p = StarkElectionParams::new(wardens(&m, max_weight), m, max_weight);
            assert_eq!(p.map(|p| p.packing().lanes), want, "n = {n}");
        }
    }

    /// The whole census range is accepted: no tally proof bounds it.
    #[test]
    fn census_up_to_max_census() {
        let m = mode();
        for n in [1, 364_481, MAX_CENSUS] {
            let (num_fields, max_value) = wardens_shape(&m, 100, n).unwrap();
            let w = ElectionParams {
                eligibility: Eligibility::Census {
                    root: [0; 32],
                    size: n,
                },
                num_fields,
                max_value,
                ballot_rules: ballot_rules(&m, 100, n).unwrap(),
                ..wardens(&m, 100)
            };
            assert_eq!(
                StarkElectionParams::new(w, m, 100).map(|_| ()),
                Ok(()),
                "{n}"
            );
        }
    }

    fn census(weight_of_2: u64) -> Vec<CensusEntry> {
        let weight = |i: u8| if i == 2 { weight_of_2 } else { 1 };
        (1..=3u8)
            .map(|i| CensusEntry {
                voter_id: [i; 32],
                weight: weight(i),
            })
            .collect()
    }

    /// A verified policy at `max_weight` 100 whose params commit to `census`.
    fn census_policy(census: &[CensusEntry], flags: u8) -> StarkElectionParams {
        census_policy_of(mode(), census, flags)
    }

    fn census_policy_of(m: BallotMode, census: &[CensusEntry], flags: u8) -> StarkElectionParams {
        let n = u32::try_from(census.len()).unwrap();
        let (num_fields, max_value) = wardens_shape(&m, 100, n).unwrap();
        let w = ElectionParams {
            flags,
            eligibility: Eligibility::Census {
                root: census_root(census).unwrap(),
                size: n,
            },
            num_fields,
            max_value,
            ballot_rules: ballot_rules(&m, 100, n).unwrap(),
            ..wardens(&m, 100)
        };
        StarkElectionParams::new(w, m, 100).unwrap()
    }

    /// With `cost_from_weight`, a census weight below the cheapest ballot's cost, or below
    /// `min_value_sum`, is refused: that voter could cast no ballot.
    #[test]
    fn check_census_refuses_weights_below_the_cheapest_ballot() {
        let cfw = |unique: bool, min_value_sum: u64| BallotMode {
            num_fields: 4,
            min_value: 1,
            max_value: 15,
            unique_values: unique,
            cost_exponent: if unique { 2 } else { 1 },
            max_value_sum: 0,
            min_value_sum,
            cost_from_weight: true,
            weighted: false,
        };
        // (mode, least weight): 4·1 < min_value_sum 6; 1 + 4 + 9 + 16 = 30 distinct.
        // Voters 1 and 3 at weight 50, voter 2 at `w`.
        let census = |w: u64| {
            let mut c = census(w);
            c[0].weight = 50;
            c[2].weight = 50;
            c
        };
        for (m, floor) in [(cfw(false, 6), 6), (cfw(false, 0), 4), (cfw(true, 0), 30)] {
            let ok = census(floor);
            let p = census_policy_of(m, &ok, FLAG_VERIFIED);
            assert_eq!(p.check_census(&ok), Ok(()), "{m:?}");
            let low = census(floor - 1);
            let p = census_policy_of(m, &low, FLAG_VERIFIED);
            assert_eq!(
                p.check_census(&low),
                Err(PolicyError::CensusBelowCost),
                "{m:?}"
            );
        }
    }

    /// A census weight above `max_weight` is refused before the election exists, as
    /// is a census the params do not commit to.
    #[test]
    fn check_census_refuses_weights_above_max_weight() {
        let at_max = census(100);
        let p = census_policy(&at_max, FLAG_VERIFIED);
        assert_eq!(p.check_census(&at_max), Ok(()));
        let above = census(101);
        let q = census_policy(&above, FLAG_VERIFIED);
        assert_eq!(q.check_census(&above), Err(PolicyError::CensusWeight));
        assert_eq!(p.check_census(&census(99)), Err(PolicyError::Census));
        assert_eq!(p.check_census(&at_max[..2]), Err(PolicyError::Census));
    }

    /// Pinned once; a change means every deployed prover and verifier disagree. The legacy ones
    /// are the same policy's under each legacy suite (`0xB5 0xC5`, `0xB6 0xC5`, `0xB6 0xC6`,
    /// `0xB7 0xC7`).
    const GOLDEN_DIGEST: &str = "8394abd40d48de1f7a6190fa9cc84ca69d80b85be7f5a3b0db8ffa5106e278bc";
    const LEGACY_GOLDEN_DIGESTS: [&str; 4] = [
        "ec7a9e9b98f3df97700965fdfb46f1ee401878ba0ca966540aed840f2b3c5544",
        "36c0cf5784a64ecc3bf5d3634fd817e78e312a6e17ed5a4deb1796a0ec0740ea",
        "ec7e814914fb52fc122481e94f5a98ac006a652d0d7cb0010ca97033bd358325",
        "dfdd338471b6922c55b042d57b5eaa490f87e1cc79d297fce84b3e96be2d8682",
    ];

    /// [`policy`] whose params carry the `ballot_rules` of legacy suite `k`.
    fn legacy_policy_at(k: usize) -> StarkElectionParams {
        let m = mode();
        let mut w = wardens(&m, 100);
        w.ballot_rules = rules_digest_for(LEGACY_PROOF_SUITES[k], &m, 100, policy().packing());
        StarkElectionParams::new(w, m, 100).unwrap()
    }

    #[test]
    fn params_digest_golden_vector() {
        let p = policy();
        let enc = p.digest_input();
        let canon = p.wardens.canonical();
        assert_eq!(enc.len(), 1 + 4 + canon.len() + 1 + 40 + 1 + 1 + 3);
        assert_eq!(enc[0], 0x04);
        assert_eq!(enc[1..5], u32::try_from(canon.len()).unwrap().to_le_bytes());
        assert_eq!(enc[enc.len() - 5..], [2, 0b100, 21, 3, 2]);
        assert_eq!(hex::encode(p.digest()), GOLDEN_DIGEST);
        for (k, golden) in LEGACY_GOLDEN_DIGESTS.into_iter().enumerate() {
            assert_eq!(
                hex::encode(legacy_policy_at(k).digest()),
                golden,
                "suite {k}"
            );
        }
    }

    #[test]
    fn params_digest_changes_with_every_field() {
        type Edit = fn(&mut StarkElectionParams);
        let edits: &[Edit] = &[
            |p| p.wardens.start += 1,
            |p| p.wardens.committee[0][0] ^= 1,
            |p| p.mode.num_fields += 1,
            |p| p.mode.min_value += 1,
            |p| p.mode.max_value += 1,
            |p| p.mode.max_value_sum += 1,
            |p| p.mode.min_value_sum += 1,
            |p| p.max_weight += 1,
            |p| p.mode.cost_exponent += 1,
            |p| p.mode.unique_values ^= true,
            |p| p.mode.cost_from_weight ^= true,
            |p| p.mode.weighted ^= true,
            |p| p.packing.bits += 1,
            |p| p.packing.slots += 1,
            |p| p.packing.lanes += 1,
            |p| p.wardens.ballot_rules[0] ^= 1,
        ];
        let base = policy().digest();
        for (i, edit) in edits.iter().enumerate() {
            let mut p = policy();
            edit(&mut p);
            assert_ne!(p.digest(), base, "edit {i}");
        }
    }

    /// Pinned once per suite, like [`GOLDEN_DIGEST`]: a change refuses every election signed
    /// before it. `LEGACY_GOLDEN_RULES` are the legacy suites', which earlier elections carry.
    const GOLDEN_RULES: &str = "eaeb66708b4f2781ab113aec8068e22655f1c2ba30b8fe0a7b70afd6fb1e4552";
    const LEGACY_GOLDEN_RULES: [&str; 4] = [
        "46e356d02159782e386bd0ffdd1be9cabd9cf85c65d81afb1bcd34a72a0cca28",
        "07af93df2873d28a34591898b4c7ed33b1a6d158ee6572133807e8545a059788",
        "77fe1ce1e1259723116502fec6e49eebc05518966eab3da2d461eab2ff47a85e",
        "19016476988d2712b8b7192aa4d5229105cb91023a1054afa687d0d305a05b98",
    ];

    #[test]
    fn ballot_rules_golden_vector() {
        let p = policy();
        assert_eq!(hex::encode(p.rules_digest()), GOLDEN_RULES);
        assert_eq!(p.wardens.ballot_rules, p.rules_digest());
        let m = mode();
        assert_eq!(ballot_rules(&m, 100, 1000), Ok(p.rules_digest()));
        assert_eq!(ballot_rules(&m, 0, 1000), Err(PolicyError::MaxWeight));
        for (k, golden) in LEGACY_GOLDEN_RULES.into_iter().enumerate() {
            assert_eq!(hex::encode(legacy_policy_at(k).rules_digest()), golden);
        }
    }

    /// Params whose `ballot_rules` name a legacy suite give a policy of that suite, which
    /// round-trips; rules under an unknown suite are refused.
    #[test]
    fn a_legacy_suite_policy_keeps_its_suite() {
        let m = mode();
        assert_eq!(policy().suite(), PROOF_SUITE);
        let at = |suite: [u8; 2]| {
            let mut w = wardens(&m, 100);
            w.ballot_rules = rules_digest_for(suite, &m, 100, policy().packing());
            StarkElectionParams::new(w, m, 100)
        };
        for (k, suite) in LEGACY_PROOF_SUITES.into_iter().enumerate() {
            let legacy = legacy_policy_at(k);
            assert_eq!(legacy.suite(), suite);
            assert_eq!(legacy.rules_digest(), legacy.wardens.ballot_rules);
            assert_ne!(legacy.rules_digest(), policy().rules_digest());
            assert_eq!(StarkElectionParams::decode(&legacy.encode()), Ok(legacy));
        }
        for unknown in [
            [0xB4, 0xC5],
            [0xB6, 0xC4],
            [0xB7, 0xC5],
            [0xB5, 0xC6],
            [0xB6, 0xC7],
            [0xB7, 0xC8],
        ] {
            assert_eq!(at(unknown), Err(PolicyError::BallotRules), "{unknown:x?}");
        }
    }

    /// Every rule, the weight bound and the packing (through the census size) change the digest;
    /// the params, which carry it, are not in it.
    #[test]
    fn ballot_rules_change_with_every_rule() {
        type Edit = fn(&mut BallotMode, &mut u64, &mut u32);
        let edits: &[Edit] = &[
            |m, _, _| m.num_fields -= 1,
            |m, _, _| m.min_value += 1,
            |m, _, _| m.max_value -= 1,
            |m, _, _| m.max_value_sum -= 1,
            |m, _, _| m.min_value_sum += 1,
            |_, w, _| *w -= 1,
            |m, _, _| m.cost_exponent -= 1,
            |m, _, _| m.unique_values ^= true,
            |m, _, _| (m.weighted, m.cost_from_weight) = (false, true),
            |m, _, _| m.weighted ^= true,
            |_, _, n| *n = 1_000_000,
        ];
        let base = ballot_rules(&mode(), 100, 1000).unwrap();
        for (i, edit) in edits.iter().enumerate() {
            let (mut m, mut w, mut n) = (mode(), 100, 1000);
            edit(&mut m, &mut w, &mut n);
            assert_ne!(ballot_rules(&m, w, n).unwrap(), base, "edit {i}");
        }
        let mut p = policy();
        p.wardens.start += 1;
        p.wardens.committee[0][0] ^= 1;
        assert_eq!(p.rules_digest(), base);
    }

    /// The rules name the proof suite and the lattice profile: another profile byte gives other
    /// rules, so a policy is never served under another commitment profile.
    #[test]
    fn ballot_rules_cover_the_suite_and_the_lattice_profile() {
        let (m, packing) = (mode(), policy().packing());
        let mut enc = vec![RULES_ENCODING_VERSION];
        enc.extend_from_slice(&PROOF_SUITE);
        push_rules(&mut enc, &m, 100, packing);
        let rules_len = enc.len();
        enc.extend_from_slice(&profile_bytes());
        assert_eq!(
            blake3::derive_key(RULES_CONTEXT, &enc),
            policy().rules_digest()
        );
        for at in [0, 1, 2, rules_len, rules_len + 39] {
            let mut other = enc.clone();
            other[at] ^= 1;
            assert_ne!(
                blake3::derive_key(RULES_CONTEXT, &other),
                policy().rules_digest()
            );
        }
        assert_eq!((PROOF_SUITE, RULES_ENCODING_VERSION), ([0xB7, 0xC6], 0x02));
        assert_eq!(
            LEGACY_PROOF_SUITES,
            [[0xB5, 0xC5], [0xB6, 0xC5], [0xB6, 0xC6], [0xB7, 0xC7]]
        );
    }

    /// `matches_policy` takes a policy only under a suite its caller lists, whatever registered
    /// it.
    #[test]
    fn matches_policy_takes_only_the_listed_suites() {
        use crate::validator::matches_policy;
        let p = policy();
        assert_eq!(matches_policy(&p, &p.wardens, &[PROOF_SUITE]), Ok(()));
        assert!(matches_policy(&p, &p.wardens, &LEGACY_PROOF_SUITES).is_err());
        for (k, suite) in LEGACY_PROOF_SUITES.into_iter().enumerate() {
            let l = legacy_policy_at(k);
            assert!(matches_policy(&l, &l.wardens, &[PROOF_SUITE]).is_err());
            assert_eq!(
                matches_policy(&l, &l.wardens, &[PROOF_SUITE, suite]),
                Ok(())
            );
        }
    }

    /// Policy bytes of an earlier policy version, or carrying wardens params of an earlier
    /// version, are refused; the digest inputs start with the current encoding versions.
    #[test]
    fn old_policy_and_params_encodings_are_refused() {
        let p = policy();
        let bytes = p.encode();
        for v in [0x01, 0x02] {
            let mut old = bytes.clone();
            old[0] = v;
            assert_eq!(
                StarkElectionParams::decode(&old),
                Err(PolicyError::Decode),
                "{v}"
            );
        }
        for v in [1, 2, 3] {
            let mut w = p.wardens.clone();
            w.version = v;
            let wire = PolicyWire {
                version: POLICY_VERSION,
                wardens: w.canonical(),
                mode: p.mode,
                max_weight: p.max_weight,
            };
            let old = postcard::to_allocvec(&wire).unwrap();
            assert_eq!(
                StarkElectionParams::decode(&old),
                Err(PolicyError::ParamsVersion),
                "params version {v}"
            );
        }
        assert_eq!(p.digest_input()[0], PARAMS_ENCODING_VERSION);
        assert_eq!((PARAMS_ENCODING_VERSION, POLICY_VERSION), (0x04, 0x03));
    }

    #[test]
    fn policy_bytes_round_trip_strictly() {
        let p = policy();
        let bytes = p.encode();
        assert_eq!(StarkElectionParams::decode(&bytes), Ok(p.clone()));
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(
            StarkElectionParams::decode(&trailing),
            Err(PolicyError::Decode)
        );
        for cut in [0, 1, bytes.len() / 2, bytes.len() - 1] {
            assert!(
                StarkElectionParams::decode(&bytes[..cut]).is_err(),
                "cut {cut}"
            );
        }
        // The earlier policy version and the next one.
        for v in [POLICY_VERSION - 1, POLICY_VERSION + 1] {
            let mut version = bytes.clone();
            version[0] = v;
            assert_eq!(
                StarkElectionParams::decode(&version),
                Err(PolicyError::Decode),
                "version {v}"
            );
        }
        // Every single-byte flip is rejected or decodes to a policy that re-encodes to it.
        for i in 0..bytes.len() {
            let mut b = bytes.clone();
            b[i] ^= 0x80;
            if let Ok(q) = StarkElectionParams::decode(&b) {
                assert_eq!(q.encode(), b);
            }
        }
        // An invalid mode is refused after decoding.
        let mut bad = p;
        bad.mode.max_value_sum = 0;
        assert_eq!(
            StarkElectionParams::decode(&bad.encode()),
            Err(PolicyError::MaxValueSum)
        );
        assert_eq!(
            StarkElectionParams::decode(&vec![0; MAX_POLICY_LEN + 1]),
            Err(PolicyError::Decode)
        );
    }
}
