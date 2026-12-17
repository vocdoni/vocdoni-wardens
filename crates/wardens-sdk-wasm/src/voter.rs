//! Voter exports (SDK spec §5, §9): open the key set against the trusted list and the organizer's
//! signature, bind the policy, read the weight, then build, sign and submit one ballot. Every step
//! is a `wardens_sdk::flow` or `wardens_circuit::voter` call, so the bytes are the native voter's.
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::wasm_bindgen;

use std::sync::{Arc, OnceLock};

use rand_core::CryptoRng;
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use wardens_ballot::mode::{BallotError, check_ballot};
use wardens_ballot::params::{MAX_POLICY_LEN, StarkElectionParams};
use wardens_circuit::circuit::{ElectionCircuit, ProveError};
use wardens_circuit::voter::build_unsigned;
use wardens_complaint::wardens::WardensComplaintVerifier;
use wardens_protocol::batch::{log_head_next, package_digests};
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::credential::Credential;
use wardens_protocol::crypto::lattice::Matrix;
use wardens_protocol::crypto::{UserPublicKey, os_rng};
use wardens_protocol::package::{
    BallotEnvelope, CLOCK_SKEW, ENVELOPE_VERSION, FullPackage, full_pkg_digest, parse_full_package,
    public_form,
};
use wardens_protocol::params::{ElectionParams, voter_id as voter_id_of};
use wardens_protocol::tags::sig as st;
use wardens_protocol::wire::{
    ApiError, BatchCommittedResponse, BatchPackagesResponse, CensusResponse, ElectionInfo, decode,
    encode,
};
use wardens_protocol::{Digest, VoterId};
use wardens_sdk::flow::{self, VoterPolicy};
use wardens_sdk::{SdkError, VerifyError};
use zeroize::{Zeroize, Zeroizing};

use crate::errors::{Error, Kind, json};
use crate::keys::Purpose;
use crate::organizer::ParamsJson;
use crate::trust::TrustedSet;
use crate::verify::parse_hex32;

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen(typescript_custom_section)]
const TS_TYPES: &str = r#"
/** `JSON.parse(keySet.describe())`: the authenticated params of an opened key set. */
export interface KeySetJson {
  electionId: string;
  paramsHex: string;
  params: ParamsJson;
  verified: boolean;
  csp: boolean;
  keySetDigest: string;
  genesis: string;
}
/** `JSON.parse(policy.describe())`; u64 values are decimal strings. */
export interface PolicyJson {
  electionId: string;
  /** SHA-256 of the policy bytes. */
  sha256: string;
  policyDigest: string;
  rulesDigest: string;
  /** Digest of the params the policy is of. */
  paramsDigest: string;
  maxWeight: string;
  mode: BallotModeJson;
  packing: { bits: number; slots: number; lanes: number };
}
/** `JSON.parse(policy_view(bytes, lanes))`: the policy as its bytes state it, bound to no
 * key set, with the per-field sums of `lanes` (decimal strings) when given. */
export interface PolicyViewJson extends PolicyJson {
  fieldTally: string[] | null;
}
/** `JSON.parse(pending.signing())`: the ballot `SignRequest` but `publicPackage`, which is
 * `pending.public_package()`. `body` and `message` are lowercase hex. */
export interface BallotSigningJson {
  purpose: "ballot";
  electionId: string;
  tag: string;
  body: string;
  message: string;
  paramsHex: string;
  pkgDigest: string;
  voterId: string;
  castAt: string;
  weight: string;
  proofBytes: number;
}
/** `JSON.parse(envelope_describe(...))`: a signed envelope checked against the key set. */
export interface EnvelopeJson {
  electionId: string;
  paramsHex: string;
  pkgDigest: string;
  voterId: string;
  castAt: string;
  weight: string;
  proofBytes: number;
  credential: boolean;
}
/** `JSON.parse(submit_response(...))`: a 200 of `POST /batches` with a verified certificate. */
export interface SubmittedJson { pkgDigest: string; batchNo: number; logHead: string; signers: number[] }
/** `JSON.parse(batch_certified(...))`: the digest's place in a batch with a verified certificate. */
export interface CertifiedJson { batchNo: number; position: number; logHead: string; signers: number[] }
/** `JSON.parse(verify_rejection(...))`: the complaint that rejected the package verified. */
export interface RejectionJson { pkgDigest: string; rejectedBy: number }
"#;

fn verification(reason: &str, detail: impl Into<String>) -> Error {
    Error::new(Kind::Verification, reason, detail)
}

fn envelope_err(detail: impl std::fmt::Display) -> Error {
    Error::invalid("envelope", detail.to_string())
}

fn cast_at_bound(detail: &str, min: Option<u64>) -> Error {
    let mut e = Error::new(Kind::Ballot, "cast_at_bound", detail);
    e.min = min.map(|m| m.to_string());
    e
}

fn encoded<T: Serialize>(v: &T) -> Result<Vec<u8>, Error> {
    encode(v).map_err(|e| Error::new(Kind::Internal, "encode", e.to_string()))
}

fn hex32(s: &str, what: &str) -> Result<[u8; 32], Error> {
    parse_hex32(s).ok_or_else(|| Error::invalid(what, "32-byte hex expected"))
}

fn public_key(pk: &[u8]) -> Result<UserPublicKey, Error> {
    UserPublicKey::from_bytes(pk)
        .map_err(|_| Error::signer("bad_public_key", "a 1952-byte ML-DSA-65 key expected"))
}

/// A key set verified against the trusted list and the organizer's signature: the only input a
/// ballot, a policy, a weight or a certificate check takes.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub struct KeySet {
    keys: VerifiedKeySet,
    /// Expanded on the first stock ballot; a verified ballot uses its circuit's.
    matrix: OnceLock<Arc<Matrix>>,
}

impl std::fmt::Debug for KeySet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KeySet({})", hex::encode(self.keys.params.election_id))
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct KeySetJson {
    election_id: String,
    params_hex: String,
    params: ParamsJson,
    verified: bool,
    csp: bool,
    key_set_digest: String,
    genesis: String,
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
impl KeySet {
    /// `canonical(params)`: what a receipt's `paramsHex` and the pins hold.
    pub fn params(&self) -> Vec<u8> {
        self.keys.params.canonical()
    }

    /// [`KeySetJson`].
    pub fn describe(&self) -> Result<String, Error> {
        let p = &self.keys.params;
        json(&KeySetJson {
            election_id: hex::encode(p.election_id),
            params_hex: hex::encode(p.canonical()),
            params: ParamsJson::of(p),
            verified: p.verified(),
            csp: p.csp_key().is_some(),
            key_set_digest: hex::encode(self.keys.key_set_digest),
            genesis: hex::encode(self.keys.genesis),
        })
    }
}

impl KeySet {
    pub fn key_set(&self) -> &VerifiedKeySet {
        &self.keys
    }

    fn matrix(&self) -> Result<Arc<Matrix>, Error> {
        if let Some(m) = self.matrix.get() {
            return Ok(m.clone());
        }
        let m = Matrix::for_election(&self.keys.params.election_id)
            .map_err(|e| Error::new(Kind::Internal, "matrix", e.to_string()))?;
        Ok(self.matrix.get_or_init(|| Arc::new(m)).clone())
    }
}

fn key_set_err(e: SdkError) -> Error {
    match e {
        SdkError::KeySetNotReady => Error::new(Kind::ElectionNotReady, "key_set", e.to_string()),
        SdkError::Verify(VerifyError::ThetaBelowTwo { .. }) => {
            verification("theta_below_two", e.to_string())
        }
        SdkError::Verify(VerifyError::ParamsMismatch) => {
            verification("params_mismatch", e.to_string())
        }
        e => verification("key_set", e.to_string()),
    }
}

/// The key set of a `GET /v1/elections/{id}` body, checked against `trusted` and the organizer's
/// signature; `theta_rule` refuses θ = 1 unless `allow_theta_one`. The pins, when given, must
/// equal the authenticated params and organizer key.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn keyset_open(
    election_info: &[u8],
    election_id_hex: &str,
    trusted: &TrustedSet,
    theta_rule: bool,
    allow_theta_one: bool,
    expected_params: Option<Vec<u8>>,
    expected_organizer: Option<Vec<u8>>,
) -> Result<KeySet, Error> {
    let id = hex32(election_id_hex, "election_id")?;
    let expected = match expected_params {
        None => None,
        Some(b) => {
            let p = ElectionParams::decode_canonical(&b)
                .map_err(|e| Error::invalid("params", e.to_string()))?;
            if p.election_id != id {
                return Err(Error::invalid(
                    "params",
                    "pinned params of another election",
                ));
            }
            Some(p)
        }
    };
    let info: ElectionInfo = decode(election_info).map_err(Error::decode)?;
    let policy = theta_rule.then_some(VoterPolicy { allow_theta_one });
    let keys = flow::open_key_set(&info, &id, trusted.trusted(), policy, expected.as_ref())
        .map_err(key_set_err)?;
    if let Some(pk) = expected_organizer
        && keys.params.organizer_pk != pk
    {
        return Err(verification(
            "organizer_mismatch",
            "the election is another organizer's",
        ));
    }
    Ok(KeySet {
        keys,
        matrix: OnceLock::new(),
    })
}

/// A verified election's policy, bound to its key set's params, with its circuit built.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub struct Policy {
    circuit: Arc<ElectionCircuit>,
    sha256: String,
}

impl std::fmt::Debug for Policy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Policy({})", self.sha256)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ModeJson {
    num_fields: u8,
    min_value: String,
    max_value: String,
    unique_values: bool,
    cost_exponent: u8,
    max_value_sum: String,
    min_value_sum: String,
    cost_from_weight: bool,
    weighted: bool,
}

#[derive(Serialize)]
struct PackingJson {
    bits: u8,
    slots: u8,
    lanes: u8,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PolicyJson<'a> {
    election_id: String,
    sha256: &'a str,
    policy_digest: String,
    rules_digest: String,
    params_digest: String,
    max_weight: String,
    mode: ModeJson,
    packing: PackingJson,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PolicyViewJson<'a> {
    #[serde(flatten)]
    policy: PolicyJson<'a>,
    field_tally: Option<Vec<String>>,
}

fn policy_json<'a>(s: &StarkElectionParams, sha256: &'a str) -> PolicyJson<'a> {
    let (m, k) = (&s.mode, s.packing());
    PolicyJson {
        election_id: hex::encode(s.wardens.election_id),
        sha256,
        policy_digest: hex::encode(s.digest()),
        rules_digest: hex::encode(s.rules_digest()),
        params_digest: hex::encode(s.wardens.digest()),
        max_weight: s.max_weight.to_string(),
        mode: ModeJson {
            num_fields: m.num_fields,
            min_value: m.min_value.to_string(),
            max_value: m.max_value.to_string(),
            unique_values: m.unique_values,
            cost_exponent: m.cost_exponent,
            max_value_sum: m.max_value_sum.to_string(),
            min_value_sum: m.min_value_sum.to_string(),
            cost_from_weight: m.cost_from_weight,
            weighted: m.weighted,
        },
        packing: PackingJson {
            bits: k.bits,
            slots: k.slots,
            lanes: k.lanes,
        },
    }
}

fn decode_lanes(s: &StarkElectionParams, lanes: &[u64]) -> Result<Vec<u64>, Error> {
    (s.packing().decode_tally(s.mode.num_fields, lanes))
        .map_err(|e| Error::invalid("tally", e.to_string()))
}

/// [`PolicyViewJson`] of policy `bytes` alone, strictly decoded, with the per-field sums of
/// `lanes` when given. Nothing is authenticated here: the policy binds only the params that
/// `paramsDigest` names, which the caller compares with a digest it trusts.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn policy_view(bytes: &[u8], lanes: Option<Vec<u64>>) -> Result<String, Error> {
    let s =
        StarkElectionParams::decode(bytes).map_err(|e| verification("policy", e.to_string()))?;
    let sums = lanes.map(|l| decode_lanes(&s, &l)).transpose()?;
    let sha256 = hex::encode(Sha256::digest(bytes));
    json(&PolicyViewJson {
        policy: policy_json(&s, &sha256),
        field_tally: sums.map(|v| v.iter().map(u64::to_string).collect()),
    })
}

/// Opens policy `bytes` for `keys`: at most `MAX_POLICY_LEN` bytes, strictly decoded (which
/// derives the packing and checks `ballot_rules`) and of exactly the authenticated params, so
/// served bytes cannot change the rules.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn policy_open(bytes: &[u8], keys: &KeySet) -> Result<Policy, Error> {
    let params = &keys.keys.params;
    if !params.verified() {
        return Err(Error::invalid(
            "not_verified",
            "an unverified election has no policy",
        ));
    }
    if bytes.len() > MAX_POLICY_LEN {
        return Err(verification("policy", "over MAX_POLICY_LEN bytes"));
    }
    let policy =
        StarkElectionParams::decode(bytes).map_err(|e| verification("policy", e.to_string()))?;
    if policy.wardens != *params {
        return Err(verification(
            "policy_mismatch",
            "the policy is not of the authenticated params",
        ));
    }
    let circuit =
        ElectionCircuit::new(policy).map_err(|e| verification("policy", e.to_string()))?;
    Ok(Policy {
        circuit: Arc::new(circuit),
        sha256: hex::encode(Sha256::digest(bytes)),
    })
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
impl Policy {
    /// [`PolicyJson`].
    pub fn describe(&self) -> Result<String, Error> {
        json(&policy_json(self.circuit.params(), &self.sha256))
    }

    /// The per-field sums of a lane tally (`Packing::decode_tally`).
    pub fn decode_tally(&self, lanes: Vec<u64>) -> Result<Vec<u64>, Error> {
        decode_lanes(self.circuit.params(), &lanes)
    }
}

impl Policy {
    pub fn policy(&self) -> &StarkElectionParams {
        self.circuit.params()
    }
}

/// Voter `voter_id_hex`'s weight in a `GET /census` body, once the census matches the
/// authenticated root and size.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn census_weight(
    census_response: &[u8],
    keys: &KeySet,
    voter_id_hex: &str,
) -> Result<u64, Error> {
    let vid = hex32(voter_id_hex, "voter_id")?;
    let params = &keys.keys.params;
    if params.csp_key().is_some() {
        return Err(Error::invalid("not_census", "a CSP election has no census"));
    }
    let r: CensusResponse = decode(census_response).map_err(Error::decode)?;
    (params.check_census(&r.census)).map_err(|e| verification("census", e.to_string()))?;
    (r.census.iter().find(|e| e.voter_id == vid))
        .map(|e| e.weight)
        .ok_or_else(|| Error::invalid("not_in_census", "the voter is not in the census"))
}

/// The credential's weight for `vid`, signed by the params' CSP key for this election; an
/// unverified election takes weight 1 only.
fn open_credential(
    params: &ElectionParams,
    bytes: &[u8],
    vid: &VoterId,
) -> Result<(u64, Credential), Error> {
    if params.csp_key().is_none() {
        return Err(Error::invalid(
            "not_csp",
            "a census election takes no credential",
        ));
    }
    let c =
        Credential::from_bytes(bytes).map_err(|e| Error::invalid("credential", e.to_string()))?;
    let w = if params.verified() {
        flow::credential_weight(params, &c, vid)
    } else {
        flow::stock_csp_weight(params, &c, vid)
    };
    let w = w.map_err(|e| Error::invalid("credential", e.to_string()))?;
    Ok((w, c))
}

/// The weight `credential` gives voter key `voter_pk` in `keys`' CSP election.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn credential_open(credential: &[u8], keys: &KeySet, voter_pk: &[u8]) -> Result<u64, Error> {
    let vid = voter_id_of(public_key(voter_pk)?.as_bytes());
    Ok(open_credential(&keys.keys.params, credential, &vid)?.0)
}

/// A ballot's `cast_at`: `now` within `[start, end]`, or for a recast after `CastAtBehind`,
/// `max` of that and `min`. `min` is the hub's untrusted hint: past `end + CLOCK_SKEW` or
/// `now + CLOCK_SKEW` it is refused, so no far-future ballot is ever signed.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn cast_at(keys: &KeySet, now: u64, min: Option<u64>) -> Result<u64, Error> {
    let p = &keys.keys.params;
    let Some(min) = min else {
        return Ok(flow::cast_at(p, now));
    };
    if min > p.end.saturating_add(CLOCK_SKEW) {
        return Err(cast_at_bound(
            "the recast is past end + CLOCK_SKEW",
            Some(min),
        ));
    }
    if min > now.saturating_add(CLOCK_SKEW) {
        return Err(cast_at_bound(
            "the recast is past now + CLOCK_SKEW",
            Some(min),
        ));
    }
    Ok(flow::recast_at(p, now, min))
}

fn rule_err(e: BallotError) -> Error {
    let reason = match e {
        BallotError::VoteCount => "vote_count",
        BallotError::Weight => "weight",
        BallotError::VoteRange => "vote_range",
        BallotError::Duplicate => "duplicate",
        BallotError::CostBelowMin => "cost_below_min",
        BallotError::CostAboveLimit => "cost_above_limit",
        BallotError::Overflow => "overflow",
    };
    Error::new(Kind::BallotRule, reason, e.to_string())
}

/// The stock rules `build_package` enforces, named before any randomness is drawn.
fn stock_rules(params: &ElectionParams, votes: &[u64]) -> Result<(), Error> {
    if votes.len() != usize::from(params.num_fields) {
        return Err(rule_err(BallotError::VoteCount));
    }
    if votes.iter().any(|&v| v > params.max_value) {
        return Err(rule_err(BallotError::VoteRange));
    }
    Ok(())
}

fn prove_err(e: ProveError) -> Error {
    match e {
        ProveError::Weight => rule_err(BallotError::Weight),
        e => Error::new(Kind::Internal, "prove", e.to_string()),
    }
}

/// A built ballot waiting for its signature. `destroy` (or `free`) drops it and zeroes the
/// package, which holds the private delivery ciphertexts.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub struct PendingBallot {
    inner: Option<Pending>,
}

impl std::fmt::Debug for PendingBallot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PendingBallot(<redacted>)")
    }
}

struct Pending {
    params: ElectionParams,
    ballot: flow::PendingBallot,
    public: Vec<u8>,
    digest: Digest,
    voter_pk: Vec<u8>,
    voter_id: VoterId,
    weight: u64,
    cast_at: u64,
}

impl Drop for Pending {
    fn drop(&mut self) {
        self.ballot.package.zeroize();
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BallotSigningJson {
    purpose: Purpose,
    election_id: String,
    tag: &'static str,
    body: String,
    message: String,
    params_hex: String,
    pkg_digest: String,
    voter_id: String,
    cast_at: String,
    weight: String,
    proof_bytes: usize,
}

/// [`ballot_prepare`] with the caller's RNG for the package (a proof's randomness stays the
/// OS's); the export passes the OS CSPRNG, native tests a seeded stream.
#[allow(clippy::too_many_arguments)]
pub fn ballot_prepare_with<R: CryptoRng + ?Sized>(
    keys: &KeySet,
    policy: Option<&Policy>,
    voter_pk: &[u8],
    votes: Vec<u64>,
    weight: u64,
    cast_at: u64,
    credential: Option<&[u8]>,
    rng: &mut R,
) -> Result<PendingBallot, Error> {
    let votes = Zeroizing::new(votes);
    let params = &keys.keys.params;
    let pk = public_key(voter_pk)?;
    let vid = voter_id_of(pk.as_bytes());
    let circuit = match (params.verified(), policy) {
        (true, Some(p)) if p.policy().wardens != *params => {
            return Err(Error::invalid("policy", "the policy is of other params"));
        }
        (true, Some(p)) => Some(p.circuit.clone()),
        (true, None) => {
            return Err(Error::invalid(
                "policy",
                "a verified election's ballot needs its policy",
            ));
        }
        (false, Some(_)) => {
            return Err(Error::invalid("policy", "an unverified election has none"));
        }
        (false, None) => None,
    };
    let csp_sig = match (params.csp_key().is_some(), credential) {
        (true, Some(c)) => {
            let (w, cred) = open_credential(params, c, &vid)?;
            if w != weight {
                return Err(Error::invalid("weight", "not the credential's weight"));
            }
            Some(cred.signature)
        }
        (true, None) => {
            return Err(Error::invalid(
                "credential",
                "a CSP election needs the voter's credential",
            ));
        }
        (false, Some(_)) => {
            return Err(Error::invalid(
                "credential",
                "a census election takes no credential",
            ));
        }
        (false, None) => None,
    };
    if cast_at < params.start || cast_at > params.end.saturating_add(CLOCK_SKEW) {
        return Err(cast_at_bound(
            "cast_at outside [start, end + CLOCK_SKEW]",
            None,
        ));
    }
    let mut ballot = match circuit {
        None => {
            if weight != 1 {
                return Err(Error::invalid(
                    "weight",
                    "an unverified election's ballots weigh 1",
                ));
            }
            stock_rules(params, &votes)?;
            let m = keys.matrix()?;
            flow::prepare_ballot(&keys.keys, &m, &vid, &votes, weight, cast_at, rng)
                .map_err(|e| Error::new(Kind::Internal, "build", e.to_string()))?
        }
        Some(c) => {
            let s = c.params();
            check_ballot(&s.mode, &votes, weight, s.max_weight).map_err(rule_err)?;
            let b = build_unsigned(&c, &keys.keys, &vid, &votes, weight, cast_at, rng)
                .map_err(prove_err)?;
            flow::PendingBallot {
                package: b.package,
                validity_proof: Some(b.proof),
                csp_sig: None,
            }
        }
    };
    ballot.csp_sig = csp_sig;
    let public = public_form(params, &ballot.package)
        .map_err(|e| Error::new(Kind::Internal, "build", e.to_string()))?;
    Ok(PendingBallot {
        inner: Some(Pending {
            params: params.clone(),
            digest: wardens_protocol::package::pkg_digest(&public),
            public,
            ballot,
            voter_pk: voter_pk.to_vec(),
            voter_id: vid,
            weight,
            cast_at,
        }),
    })
}

/// One ballot of voter key `voter_pk` over the key set of an unverified election, cast at
/// `cast_at`: weight 1, the fields' range and, in CSP mode, `credential` checked and its
/// signature carried. A broken rule is `ballotRule`, named, never with a value.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn ballot_prepare(
    keys: &KeySet,
    voter_pk: &[u8],
    votes: Vec<u64>,
    weight: u64,
    cast_at: u64,
    credential: Option<Vec<u8>>,
) -> Result<PendingBallot, Error> {
    let c = credential.as_deref();
    ballot_prepare_with(
        keys,
        None,
        voter_pk,
        votes,
        weight,
        cast_at,
        c,
        &mut os_rng(),
    )
}

/// [`ballot_prepare`] for a verified election with its opened `policy`: the mode's rules, then
/// the proof, verified before returning. A separate export because wasm-bindgen takes no
/// `Option<&Policy>`, and an owned one would consume the handle.
#[allow(clippy::too_many_arguments)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn ballot_prepare_verified(
    keys: &KeySet,
    policy: &Policy,
    voter_pk: &[u8],
    votes: Vec<u64>,
    weight: u64,
    cast_at: u64,
    credential: Option<Vec<u8>>,
) -> Result<PendingBallot, Error> {
    let c = credential.as_deref();
    let p = Some(policy);
    ballot_prepare_with(keys, p, voter_pk, votes, weight, cast_at, c, &mut os_rng())
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
impl PendingBallot {
    fn pending(&self) -> Result<&Pending, Error> {
        (self.inner.as_ref()).ok_or_else(|| Error::invalid("destroyed", "the ballot was destroyed"))
    }

    /// `pkgDigest`, lowercase hex: the receipt.
    pub fn pkg_digest(&self) -> Result<String, Error> {
        Ok(hex::encode(self.pending()?.digest))
    }

    /// [`BallotSigningJson`]: tag `ballot` over `pkgDigest`.
    pub fn signing(&self) -> Result<String, Error> {
        let p = self.pending()?;
        let s = flow::ballot_signing(&p.digest);
        json(&BallotSigningJson {
            purpose: Purpose::Ballot,
            election_id: hex::encode(p.params.election_id),
            tag: s.tag,
            body: hex::encode(&s.body),
            message: hex::encode(wardens_protocol::crypto::signing_message(s.tag, &s.body)),
            params_hex: hex::encode(p.params.canonical()),
            pkg_digest: hex::encode(p.digest),
            voter_id: hex::encode(p.voter_id),
            cast_at: p.cast_at.to_string(),
            weight: p.weight.to_string(),
            proof_bytes: p.ballot.validity_proof.as_ref().map_or(0, Vec::len),
        })
    }

    /// The package's public form: the ballot `SignRequest`'s `publicPackage`.
    pub fn public_package(&self) -> Result<Vec<u8>, Error> {
        Ok(self.pending()?.public.clone())
    }

    /// `canonical(params)`: the ballot `SignRequest`'s params.
    pub fn params(&self) -> Result<Vec<u8>, Error> {
        Ok(self.pending()?.params.canonical())
    }

    /// The postcard envelope once `sig` is the voter key's signature of [`Self::signing`];
    /// another signature is `signer` `bad_signature`. The handle stays usable until freed.
    pub fn finish(&self, sig: &[u8]) -> Result<Vec<u8>, Error> {
        let p = self.pending()?;
        let mut env = (p.ballot.clone())
            .finish(&p.params, p.voter_pk.clone(), sig.to_vec())
            .map_err(|e| Error::signer("bad_signature", e.to_string()))?;
        let out = encoded(&env);
        env.package.zeroize();
        out
    }

    /// Drops the ballot and zeroes its package; later calls fail with `invalidInput`
    /// `destroyed`.
    pub fn destroy(&mut self) {
        self.inner = None;
    }
}

/// A postcard envelope of `params`' election, checked as admission would short of the census
/// and the proof: version, strict full-form package, the voter key's id and signature, a proof
/// exactly in a verified election, a credential of the CSP key exactly in a CSP one.
fn open_envelope(
    bytes: &[u8],
    params: &ElectionParams,
) -> Result<(BallotEnvelope, FullPackage), Error> {
    let env: BallotEnvelope = decode(bytes).map_err(envelope_err)?;
    if env.version != ENVELOPE_VERSION {
        return Err(envelope_err("another envelope version"));
    }
    let full = parse_full_package(params, &env.package).map_err(envelope_err)?;
    let pk = UserPublicKey::from_bytes(&env.voter_pk).map_err(envelope_err)?;
    if voter_id_of(pk.as_bytes()) != full.voter_id {
        return Err(envelope_err("the voter id is not the key's"));
    }
    (pk.verify(st::BALLOT, &full.digest(), &env.voter_sig))
        .map_err(|_| envelope_err("bad voter signature"))?;
    if params.verified() != env.validity_proof.is_some() {
        return Err(envelope_err("a proof exactly in a verified election"));
    }
    if !params.verified() && full.weight != 1 {
        return Err(envelope_err("an unverified election's ballots weigh 1"));
    }
    match (params.csp_key(), &env.csp_sig) {
        (Some(k), Some(sig)) => (k.verify(&params.election_id, &full.voter_id, full.weight, sig))
            .map_err(|e| envelope_err(format!("credential: {e}")))?,
        (None, None) => {}
        _ => return Err(envelope_err("a credential exactly in a CSP election")),
    }
    Ok((env, full))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EnvelopeJson {
    election_id: String,
    params_hex: String,
    pkg_digest: String,
    voter_id: String,
    cast_at: String,
    weight: String,
    proof_bytes: usize,
    credential: bool,
}

/// [`EnvelopeJson`] of a built envelope of `keys`' election (`parseBuiltBallot`,
/// `submitBallot`); anything that would not be this election's admissible ballot is refused.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn envelope_describe(envelope: &[u8], keys: &KeySet) -> Result<String, Error> {
    let params = &keys.keys.params;
    let (env, full) = open_envelope(envelope, params)?;
    json(&EnvelopeJson {
        election_id: hex::encode(params.election_id),
        params_hex: hex::encode(params.canonical()),
        pkg_digest: hex::encode(full.digest()),
        voter_id: hex::encode(full.voter_id),
        cast_at: full.cast_at.to_string(),
        weight: full.weight.to_string(),
        proof_bytes: env.validity_proof.as_ref().map_or(0, Vec::len),
        credential: env.csp_sig.is_some(),
    })
}

/// The `POST /v1/elections/{id}/batches` body of one envelope, within `MAX_BATCH_BYTES`.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn submit_request(election_id_hex: &str, envelope: &[u8]) -> Result<Vec<u8>, Error> {
    let id = hex32(election_id_hex, "election_id")?;
    let env: BallotEnvelope = decode(envelope).map_err(envelope_err)?;
    let envs = vec![env];
    flow::check_batch_size(&envs).map_err(|e| Error::invalid("batch_size", e.to_string()))?;
    encoded(&flow::batch_request(id, envs))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SubmittedJson {
    pkg_digest: String,
    batch_no: u32,
    log_head: String,
    signers: Vec<u8>,
}

/// A 200 of `POST /batches` for `envelope` alone: the certificate verified against `trusted`
/// over the package and the log head it chains to, as `Sequencer::check` does. A lone package
/// the hub holds is a `BatchRejected` answer, never a 200: a certificate covers no empty batch.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn submit_response(
    keys: &KeySet,
    envelope: &[u8],
    response: &[u8],
    trusted: &TrustedSet,
) -> Result<String, Error> {
    let env: BallotEnvelope = decode(envelope).map_err(envelope_err)?;
    let digest = full_pkg_digest(&keys.keys.params, &env.package).map_err(envelope_err)?;
    let resp: BatchCommittedResponse = decode(response).map_err(Error::decode)?;
    let packages = std::slice::from_ref(&env.package);
    flow::check_committed(&keys.keys, trusted.trusted(), packages, &resp)
        .map_err(|e| verification("certificate", e.to_string()))?;
    let c = &resp.certificate;
    json(&SubmittedJson {
        pkg_digest: hex::encode(digest),
        batch_no: c.batch_no,
        log_head: hex::encode(resp.log_head),
        signers: c.acks.iter().map(|a| a.index).collect(),
    })
}

/// The `min` of a `CastAtBehind` refusal in an `ApiError` body, if it holds one.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn cast_at_behind(api_error: &[u8]) -> Result<Option<u64>, Error> {
    let e: ApiError = decode(api_error).map_err(Error::decode)?;
    Ok(SdkError::Api(e).cast_at_behind())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CertifiedJson {
    batch_no: u32,
    position: u32,
    log_head: String,
    signers: Vec<u8>,
}

/// `pkg_digest_hex` in a `GET /batches/{n}/packages` body whose log entry is its certificate's
/// and whose certificate `trusted` wardens signed over exactly the served packages.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn batch_certified(
    keys: &KeySet,
    batch_packages_response: &[u8],
    pkg_digest_hex: &str,
    trusted: &TrustedSet,
) -> Result<String, Error> {
    let d = hex32(pkg_digest_hex, "pkg_digest")?;
    let r: BatchPackagesResponse = decode(batch_packages_response).map_err(Error::decode)?;
    let params = &keys.keys.params;
    let (e, c) = (&r.entry, &r.entry.cert);
    let consistent = c.election_id == params.election_id
        && (c.batch_no, c.prev_head, c.d_b, c.k) == (e.batch_no, e.prev_head, e.d_b, e.k)
        && log_head_next(&e.prev_head, e.batch_no, &e.d_b) == e.log_head;
    if !consistent {
        return Err(verification(
            "certificate",
            "the log entry is not its certificate's",
        ));
    }
    let packages: Vec<Vec<u8>> = r.envelopes.iter().map(|x| x.package.clone()).collect();
    (c.verify_with_packages(params, trusted.trusted(), &packages))
        .map_err(|e| verification("certificate", e.to_string()))?;
    let position = (package_digests(&packages).iter().position(|x| *x == d))
        .and_then(|p| u32::try_from(p).ok())
        .ok_or_else(|| verification("not_in_batch", "the package is not in this batch"))?;
    json(&CertifiedJson {
        batch_no: e.batch_no,
        position,
        log_head: hex::encode(e.log_head),
        signers: c.acks.iter().map(|a| a.index).collect(),
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RejectionJson {
    pkg_digest: String,
    rejected_by: u8,
}

/// Checks the complaint `proof` of warden `index` that rejected `envelope` for good
/// (`PackageStatus::Rejected`), against its key in `keys`.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn verify_rejection(
    keys: &KeySet,
    envelope: &[u8],
    index: u8,
    proof: &[u8],
) -> Result<String, Error> {
    let env: BallotEnvelope = decode(envelope).map_err(envelope_err)?;
    let digest = full_pkg_digest(&keys.keys.params, &env.package).map_err(envelope_err)?;
    let v = WardensComplaintVerifier;
    wardens_sdk::verify_rejection(&keys.keys, &env.package, index, proof, &v)
        .map_err(|e| verification("rejection", e.to_string()))?;
    json(&RejectionJson {
        pkg_digest: hex::encode(digest),
        rejected_by: index,
    })
}

/// Test hook (never in the shipped file): every warden's delivery ciphertext of `envelope`, for
/// the e2e's scan that none of them is ever served.
#[cfg(feature = "test-hooks")]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn envelope_ciphertexts(envelope: &[u8], keys: &KeySet) -> Result<Vec<String>, Error> {
    let env: BallotEnvelope = decode(envelope).map_err(envelope_err)?;
    let full = parse_full_package(&keys.keys.params, &env.package).map_err(envelope_err)?;
    Ok(full.cts.iter().map(|c| hex::encode(c.as_bytes())).collect())
}
