//! Election groups (SPEC.md "Election groups"): one national vote as S census elections, the
//! shards, named by a group id that commits to the partition and window, a signed manifest that
//! lists every shard, rerun amendments and the transcript of a group's final state.
use rand_core::CryptoRng;
use serde::{Deserialize, Serialize};
use wardens_crypto::{
    CryptoError, Digest, HashStream, USER_PK_LEN, UserPublicKey, UserSigningKey, h,
};

use crate::encoding::{Reader, Writer};
use crate::error::DecodeError;
use crate::params::{
    ELIGIBILITY_CENSUS, ElectionParams, Eligibility, FLAG_VERIFIED, MAX_CENSUS, MAX_NU,
};
use crate::state::{ElectionState, FailReason};
use crate::tags::{hash as ht, sig as st};
use crate::{ElectionId, VoterId, WardenId};

/// First byte of a manifest and of an amendment.
pub const GROUP_VERSION: u8 = 1;
pub const MAX_SHARDS: u16 = 1024;
/// Smallest shard census: smaller ones reveal too much through their public tallies.
pub const MIN_SHARD_VOTERS: u32 = 1_000;
/// URLs per shard: mirrors or front ends of the one hub that keeps the shard's log.
pub const MAX_SHARD_URLS: usize = 4;
pub const MAX_HUB_URL_BYTES: usize = 256;
/// Largest policy part of [`GroupCommon`]: a ballot mode and its weight bound.
pub const MAX_POLICY_RULES: usize = 512;
/// Shard `i` holds exactly the voters with `shard_of = i`.
pub const RULE_HASH: u8 = 0x01;
/// Any disjoint partition the organizer chose.
pub const RULE_DISTRICT: u8 = 0x02;
/// A close issued earlier than `end` minus this is early; wardens close on their own from then.
pub const EARLY_CLOSE_SLACK: u64 = 60;
/// Reruns of one shard at most (ruling R17): attempts are `1..=MAX_RERUNS`.
pub const MAX_RERUNS: u16 = 3;
/// Default shortest time between an amendment's post and its rerun's `start`.
pub const AMEND_LEAD: u64 = 24 * 3600;

/// Why a group object is refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum GroupError {
    #[error("decode: {0}")]
    Decode(#[from] DecodeError),
    #[error("a group holds 1 to 1024 shards")]
    Shards,
    #[error("an election is listed twice")]
    DuplicateElection,
    #[error("start must be < end")]
    Window,
    #[error("groups are census mode only")]
    Eligibility,
    #[error("unknown shard rule")]
    Rule,
    #[error("a shard census holds fewer than 1,000 or more than 1,000,000 voters")]
    ShardSize,
    #[error("a district shard is under 1/8 of the mean shard")]
    DistrictShard,
    #[error("roll_size is not the sum of the shard sizes")]
    RollSize,
    #[error("a shard lists 0 or more than 4 URLs")]
    UrlCount,
    #[error("hub URL {0:?} is not an https URL without credentials, query or fragment")]
    Url(String),
    #[error("group_id does not recompute")]
    GroupId,
    #[error("organizer public key has the wrong length")]
    OrganizerKey,
    #[error("signature: {0}")]
    Signature(CryptoError),
    #[error("the object names another group or manifest")]
    OtherGroup,
    #[error("shard index out of range")]
    Index,
    #[error("an amendment's attempt is 1 to 3")]
    Attempt,
    #[error("rerun hub {0:?} is not listed in the manifest")]
    ForeignHub(String),
    #[error("unknown election state code")]
    State,
    #[error("unknown amendment cause, or a state that does not fit it")]
    Cause,
}

/// Readers that accept `http` hub URLs on loopback hosts: development and tests only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UrlPolicy {
    pub loopback_http: bool,
}

/// `https://host[:port][/path]`, at most [`MAX_HUB_URL_BYTES`], no credentials, query or
/// fragment; `http` only on a loopback host and only with `policy.loopback_http`.
pub fn hub_url_ok(url: &str, policy: UrlPolicy) -> bool {
    if url.len() > MAX_HUB_URL_BYTES
        || !url
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'@' | b'?' | b'#' | b'\\'))
    {
        return false;
    }
    let (rest, https) = match url.strip_prefix("https://") {
        Some(r) => (r, true),
        None => match url.strip_prefix("http://") {
            Some(r) if policy.loopback_http => (r, false),
            _ => return false,
        },
    };
    let Some(host) = host_of(rest.split('/').next().unwrap_or("")) else {
        return false;
    };
    https || is_loopback(host)
}

fn is_loopback(host: &str) -> bool {
    host == "localhost" || host == "[::1]" || host.strip_prefix("127.").is_some_and(dotted)
}

fn dotted(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 3 && parts.iter().all(|p| p.parse::<u8>().is_ok())
}

/// The host of `host[:port]` or `[v6][:port]`; `None` if empty or the port is not digits.
fn host_of(authority: &str) -> Option<&str> {
    let split = if authority.starts_with('[') {
        authority.find(']')? + 1
    } else {
        authority.find(':').unwrap_or(authority.len())
    };
    let (host, port) = (authority.get(..split)?, authority.get(split..)?);
    let port_ok = port.is_empty()
        || port
            .strip_prefix(':')
            .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    (port_ok && !host.is_empty()).then_some(host)
}

/// What every original shard shares (owner ruling: one committee): its wardens params and,
/// in a verified group, its ballot mode and weight bound (`policy`, empty in a stock group).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupCommon {
    pub nu: u8,
    pub theta: u8,
    pub quorum_q: u8,
    pub num_fields: u8,
    pub max_value: u64,
    pub flags: u8,
    pub committee: Vec<WardenId>,
    pub policy: Vec<u8>,
}

impl GroupCommon {
    /// The common part of `params`, with the policy rules the caller read for them.
    pub fn of_params(params: &ElectionParams, policy: Vec<u8>) -> GroupCommon {
        GroupCommon {
            nu: params.nu,
            theta: params.theta,
            quorum_q: params.quorum_q,
            num_fields: params.num_fields,
            max_value: params.max_value,
            flags: params.flags,
            committee: params.committee.clone(),
            policy,
        }
    }

    /// `u8(ν) || u8(θ) || u8(q) || u8(nf) || u64(max_value) || u8(flags) || ν × warden_id ||
    /// var(policy)`.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(16 + 32 * self.committee.len() + self.policy.len());
        w.u8(self.nu)
            .u8(self.theta)
            .u8(self.quorum_q)
            .u8(self.num_fields)
            .u64(self.max_value)
            .u8(self.flags);
        for id in &self.committee {
            w.raw(id);
        }
        w.var_bytes(&self.policy);
        w.finish()
    }

    /// Strict inverse of [`GroupCommon::encode`].
    pub fn decode(bytes: &[u8]) -> Result<GroupCommon, DecodeError> {
        let mut r = Reader::new(bytes);
        let nu = r.u8()?;
        if nu == 0 || nu > MAX_NU {
            return Err(DecodeError::InvalidValue("nu"));
        }
        let (theta, quorum_q, num_fields) = (r.u8()?, r.u8()?, r.u8()?);
        let max_value = r.u64()?;
        let flags = r.u8()?;
        let mut committee = Vec::with_capacity(usize::from(nu));
        for _ in 0..nu {
            committee.push(r.array()?);
        }
        let policy = r.var_bytes(MAX_POLICY_RULES)?.to_vec();
        r.finish()?;
        Ok(GroupCommon {
            nu,
            theta,
            quorum_q,
            num_fields,
            max_value,
            flags,
            committee,
            policy,
        })
    }

    /// `H("group-common", encode())`.
    pub fn digest(&self) -> Digest {
        h(ht::GROUP_COMMON, &[&self.encode()])
    }

    /// `params` carry these wardens params (the policy is the caller's to compare). A rerun may
    /// add the verified flag, so `with_flags = false` leaves that bit out.
    pub fn matches_params(&self, params: &ElectionParams, with_flags: bool) -> bool {
        let flags_ok = if with_flags {
            params.flags == self.flags
        } else {
            params.flags & !FLAG_VERIFIED == self.flags & !FLAG_VERIFIED
        };
        params.nu == self.nu
            && params.theta == self.theta
            && params.quorum_q == self.quorum_q
            && params.num_fields == self.num_fields
            && params.max_value == self.max_value
            && params.committee == self.committee
            && flags_ok
    }
}

/// One shard of a manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardEntry {
    pub census_root: Digest,
    pub size: u32,
    pub election_id: ElectionId,
    pub params_digest: Digest,
    pub urls: Vec<String>,
}

/// The organizer's list of a group's shards (`organizer-request/group`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupManifest {
    pub group_id: Digest,
    pub group_nonce: [u8; 32],
    pub organizer_pk: Vec<u8>,
    pub start: u64,
    pub end: u64,
    pub rule: u8,
    pub common: GroupCommon,
    pub shards: Vec<ShardEntry>,
}

/// `H("group-roll", u8(rule) || u8(0x01) || u64(start) || u64(end) || common_digest || u16(S)
/// || S × (census_root || u32(size)))`.
pub fn group_roll(
    rule: u8,
    start: u64,
    end: u64,
    common: &Digest,
    shards: &[(Digest, u32)],
) -> Digest {
    let mut s = HashStream::new(ht::GROUP_ROLL);
    s.update(&[rule, ELIGIBILITY_CENSUS])
        .update(&start.to_le_bytes())
        .update(&end.to_le_bytes())
        .update(common)
        .update(
            &u16::try_from(shards.len())
                .unwrap_or(u16::MAX)
                .to_le_bytes(),
        );
    for (root, size) in shards {
        s.update(root).update(&size.to_le_bytes());
    }
    s.finalize()
}

/// `H("group-id", var(organizer_pk) || group_nonce || roll)`.
pub fn group_id(organizer_pk: &[u8], group_nonce: &[u8; 32], roll: &Digest) -> Digest {
    let mut w = Writer::with_capacity(4 + organizer_pk.len() + 64);
    w.var_bytes(organizer_pk).raw(group_nonce).raw(roll);
    h(ht::GROUP_ID, &[&w.finish()])
}

/// `u64_le(H("group-shard", var(organizer_pk) || group_nonce || voter_id)[0..8]) mod S`. Keyed
/// by the nonce, which the organizer draws after the roll is frozen; nobody can check that.
pub fn shard_of(organizer_pk: &[u8], group_nonce: &[u8; 32], voter: &VoterId, shards: u16) -> u16 {
    ShardRule::new(organizer_pk, group_nonce, shards).of(voter)
}

/// [`shard_of`] for many voters of one group: the organizer key and nonce are absorbed once.
#[derive(Clone)]
pub struct ShardRule {
    prefix: HashStream,
    shards: u16,
}

impl ShardRule {
    pub fn new(organizer_pk: &[u8], group_nonce: &[u8; 32], shards: u16) -> ShardRule {
        let mut prefix = HashStream::new(ht::GROUP_SHARD);
        let len = u32::try_from(organizer_pk.len()).unwrap_or(u32::MAX);
        prefix
            .update(&len.to_le_bytes())
            .update(organizer_pk)
            .update(group_nonce);
        ShardRule {
            prefix,
            shards: shards.max(1),
        }
    }

    pub fn of(&self, voter: &VoterId) -> u16 {
        let d = self.prefix.clone().update(voter).finalize();
        let first = *d.first_chunk::<8>().unwrap_or(&[0; 8]);
        let v = u64::from_le_bytes(first) % u64::from(self.shards);
        u16::try_from(v).unwrap_or(0)
    }
}

/// `H("group-manifest", canonical)`: with the group id, how links, receipts and audits name it.
pub fn manifest_digest(canonical: &[u8]) -> Digest {
    h(ht::GROUP_MANIFEST, &[canonical])
}

impl GroupManifest {
    pub fn shard_count(&self) -> u16 {
        u16::try_from(self.shards.len()).unwrap_or(u16::MAX)
    }

    /// `Σ size`, the voters of the roll.
    pub fn roll_size(&self) -> u64 {
        self.shards.iter().map(|s| u64::from(s.size)).sum()
    }

    pub fn roll(&self) -> Digest {
        let shards: Vec<(Digest, u32)> = self
            .shards
            .iter()
            .map(|s| (s.census_root, s.size))
            .collect();
        group_roll(
            self.rule,
            self.start,
            self.end,
            &self.common.digest(),
            &shards,
        )
    }

    /// The group id these fields give.
    pub fn compute_group_id(&self) -> Digest {
        group_id(&self.organizer_pk, &self.group_nonce, &self.roll())
    }

    pub fn shard_of(&self, voter: &VoterId) -> u16 {
        shard_of(
            &self.organizer_pk,
            &self.group_nonce,
            voter,
            self.shard_count(),
        )
    }

    /// The index that lists `election_id`.
    pub fn index_of(&self, election_id: &ElectionId) -> Option<u16> {
        let i = self
            .shards
            .iter()
            .position(|s| s.election_id == *election_id)?;
        u16::try_from(i).ok()
    }

    pub fn shard(&self, index: u16) -> Option<&ShardEntry> {
        self.shards.get(usize::from(index))
    }

    /// `u8(1) || group_id || group_nonce || var(organizer_pk) || u64(start) || u64(end) ||
    /// u8(rule) || u8(0x01) || u64(roll_size) || var(common) || u16(S) || S × (census_root ||
    /// u32(size) || election_id || params_digest || u8(n) || n × var(hub_url))`.
    pub fn canonical(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(2200 + self.shards.len() * 400);
        w.u8(GROUP_VERSION)
            .raw(&self.group_id)
            .raw(&self.group_nonce)
            .var_bytes(&self.organizer_pk)
            .u64(self.start)
            .u64(self.end)
            .u8(self.rule)
            .u8(ELIGIBILITY_CENSUS)
            .u64(self.roll_size())
            .var_bytes(&self.common.encode())
            .raw(&self.shard_count().to_le_bytes());
        for s in &self.shards {
            w.raw(&s.census_root)
                .u32(s.size)
                .raw(&s.election_id)
                .raw(&s.params_digest)
                .u8(u8::try_from(s.urls.len()).unwrap_or(u8::MAX));
            for u in &s.urls {
                w.var_bytes(u.as_bytes());
            }
        }
        w.finish()
    }

    /// Strict inverse of [`GroupManifest::canonical`] with every rule of SPEC.md "Election
    /// groups" but the signature: sizes, distinct ids, URLs, the district floor and the group id.
    pub fn decode(bytes: &[u8], urls: UrlPolicy) -> Result<GroupManifest, GroupError> {
        let mut r = Reader::new(bytes);
        if r.u8()? != GROUP_VERSION {
            return Err(DecodeError::InvalidValue("group version").into());
        }
        let group_id = r.array()?;
        let group_nonce = r.array()?;
        let organizer_pk = r.var_bytes(USER_PK_LEN)?.to_vec();
        if organizer_pk.len() != USER_PK_LEN {
            return Err(GroupError::OrganizerKey);
        }
        let (start, end) = (r.u64()?, r.u64()?);
        if start >= end {
            return Err(GroupError::Window);
        }
        let rule = r.u8()?;
        if rule != RULE_HASH && rule != RULE_DISTRICT {
            return Err(GroupError::Rule);
        }
        if r.u8()? != ELIGIBILITY_CENSUS {
            return Err(GroupError::Eligibility);
        }
        let roll_size = r.u64()?;
        let common = GroupCommon::decode(r.var_bytes(16 + 32 * 16 + 4 + MAX_POLICY_RULES)?)?;
        let count = u16::from_le_bytes(r.array()?);
        if count == 0 || count > MAX_SHARDS {
            return Err(GroupError::Shards);
        }
        let mut shards = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            shards.push(read_shard(&mut r, urls)?);
        }
        r.finish()?;
        let m = GroupManifest {
            group_id,
            group_nonce,
            organizer_pk,
            start,
            end,
            rule,
            common,
            shards,
        };
        m.check(roll_size)?;
        Ok(m)
    }

    fn check(&self, roll_size: u64) -> Result<(), GroupError> {
        let mut ids: Vec<&ElectionId> = self.shards.iter().map(|s| &s.election_id).collect();
        ids.sort_unstable();
        if ids.windows(2).any(|w| matches!(w, [a, b] if a == b)) {
            return Err(GroupError::DuplicateElection);
        }
        if self
            .shards
            .iter()
            .any(|s| s.size < MIN_SHARD_VOTERS || s.size > MAX_CENSUS)
        {
            return Err(GroupError::ShardSize);
        }
        if roll_size != self.roll_size() {
            return Err(GroupError::RollSize);
        }
        let smallest = self
            .shards
            .iter()
            .map(|s| u64::from(s.size))
            .min()
            .unwrap_or(0);
        if self.rule == RULE_DISTRICT && smallest * 8 * u64::from(self.shard_count()) < roll_size {
            return Err(GroupError::DistrictShard);
        }
        if self.compute_group_id() != self.group_id {
            return Err(GroupError::GroupId);
        }
        Ok(())
    }
}

fn read_urls(r: &mut Reader<'_>, policy: UrlPolicy) -> Result<Vec<String>, GroupError> {
    let n = usize::from(r.u8()?);
    if n == 0 || n > MAX_SHARD_URLS {
        return Err(GroupError::UrlCount);
    }
    let mut urls = Vec::with_capacity(n);
    for _ in 0..n {
        let raw = r.var_bytes(MAX_HUB_URL_BYTES)?;
        let url = String::from_utf8(raw.to_vec())
            .map_err(|_| GroupError::Url(String::from_utf8_lossy(raw).into_owned()))?;
        if !hub_url_ok(&url, policy) {
            return Err(GroupError::Url(url));
        }
        urls.push(url);
    }
    Ok(urls)
}

fn read_shard(r: &mut Reader<'_>, policy: UrlPolicy) -> Result<ShardEntry, GroupError> {
    Ok(ShardEntry {
        census_root: r.array()?,
        size: r.u32()?,
        election_id: r.array()?,
        params_digest: r.array()?,
        urls: read_urls(r, policy)?,
    })
}

fn write_urls(w: &mut Writer, urls: &[String]) {
    w.u8(u8::try_from(urls.len()).unwrap_or(u8::MAX));
    for u in urls {
        w.var_bytes(u.as_bytes());
    }
}

/// A group object as posted and served: its canonical bytes and the organizer's ML-DSA-65
/// signature over them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedGroupObject {
    pub bytes: Vec<u8>,
    pub sig: Vec<u8>,
}

fn verify_sig(pk: &[u8], tag: &str, obj: &SignedGroupObject) -> Result<(), GroupError> {
    let pk = UserPublicKey::from_bytes(pk).map_err(GroupError::Signature)?;
    pk.verify(tag, &obj.bytes, &obj.sig)
        .map_err(GroupError::Signature)
}

/// Signs `m` under `organizer-request/group`.
pub fn sign_manifest<R: CryptoRng + ?Sized>(
    m: &GroupManifest,
    sk: &UserSigningKey,
    rng: &mut R,
) -> Result<SignedGroupObject, CryptoError> {
    let bytes = m.canonical();
    let sig = sk.sign(st::GROUP, &bytes, rng)?;
    Ok(SignedGroupObject { bytes, sig })
}

/// A manifest decoded and checked, its signature under its own organizer key, and its digest.
pub fn open_manifest(
    obj: &SignedGroupObject,
    urls: UrlPolicy,
) -> Result<(GroupManifest, Digest), GroupError> {
    let m = GroupManifest::decode(&obj.bytes, urls)?;
    verify_sig(&m.organizer_pk, st::GROUP, obj)?;
    Ok((m, manifest_digest(&obj.bytes)))
}

/// Stable one-byte code of an election state in amendments and transcripts; 0 is "unknown".
pub fn state_code(s: ElectionState) -> u8 {
    match s {
        ElectionState::KeyCeremony => 1,
        ElectionState::Ready => 2,
        ElectionState::Closing => 3,
        ElectionState::Tallying => 4,
        ElectionState::Finished => 5,
        ElectionState::Failed(FailReason::CeremonyTimeout) => 6,
        ElectionState::Failed(FailReason::TallyTimeout) => 7,
        ElectionState::Failed(FailReason::Inconsistent) => 8,
    }
}

/// Inverse of [`state_code`]; `None` for 0 and unknown codes.
pub fn state_of_code(c: u8) -> Option<ElectionState> {
    Some(match c {
        1 => ElectionState::KeyCeremony,
        2 => ElectionState::Ready,
        3 => ElectionState::Closing,
        4 => ElectionState::Tallying,
        5 => ElectionState::Finished,
        6 => ElectionState::Failed(FailReason::CeremonyTimeout),
        7 => ElectionState::Failed(FailReason::TallyTimeout),
        8 => ElectionState::Failed(FailReason::Inconsistent),
        _ => return None,
    })
}

/// Why a shard is rerun, as the organizer states it in the amendment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AmendCause {
    /// The replaced election ended `Failed(_)`: `prev_state` names how.
    Failed,
    /// The replaced election passed its `start` with no manifest at its hub.
    NoManifest,
    /// The replaced election was closed before `end − 60 s`.
    ClosedEarly,
    /// The replaced election's hub cannot serve it.
    Unavailable,
}

impl AmendCause {
    pub fn code(self) -> u8 {
        match self {
            AmendCause::Failed => 1,
            AmendCause::NoManifest => 2,
            AmendCause::ClosedEarly => 3,
            AmendCause::Unavailable => 4,
        }
    }

    pub fn from_code(c: u8) -> Option<AmendCause> {
        Some(match c {
            1 => AmendCause::Failed,
            2 => AmendCause::NoManifest,
            3 => AmendCause::ClosedEarly,
            4 => AmendCause::Unavailable,
            _ => return None,
        })
    }
}

/// The organizer's rerun of shard `index` (`organizer-request/group-amend`): election
/// `election_id` replaces `prev_election_id`, the original or attempt − 1.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupAmend {
    pub group_id: Digest,
    pub manifest_digest: Digest,
    pub index: u16,
    pub attempt: u16,
    pub prev_election_id: ElectionId,
    /// [`state_code`] of the replaced election as the organizer saw it; 0 if unknown.
    pub prev_state: u8,
    pub cause: AmendCause,
    pub election_id: ElectionId,
    pub params_digest: Digest,
    pub urls: Vec<String>,
}

impl GroupAmend {
    /// `u8(1) || group_id || manifest_digest || u16(index) || u16(attempt) || prev_election_id
    /// || u8(prev_state) || u8(cause) || election_id || params_digest || u8(n) || n ×
    /// var(hub_url)`.
    pub fn canonical(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(200 + self.urls.len() * 260);
        w.u8(GROUP_VERSION)
            .raw(&self.group_id)
            .raw(&self.manifest_digest)
            .raw(&self.index.to_le_bytes())
            .raw(&self.attempt.to_le_bytes())
            .raw(&self.prev_election_id)
            .u8(self.prev_state)
            .u8(self.cause.code())
            .raw(&self.election_id)
            .raw(&self.params_digest);
        write_urls(&mut w, &self.urls);
        w.finish()
    }

    /// Strict inverse of [`GroupAmend::canonical`]: attempt ≥ 1, a known cause, and a
    /// `Failed(_)` state with cause `Failed`.
    pub fn decode(bytes: &[u8], urls: UrlPolicy) -> Result<GroupAmend, GroupError> {
        let mut r = Reader::new(bytes);
        if r.u8()? != GROUP_VERSION {
            return Err(DecodeError::InvalidValue("group version").into());
        }
        let group_id = r.array()?;
        let manifest_digest = r.array()?;
        let index = u16::from_le_bytes(r.array()?);
        let attempt = u16::from_le_bytes(r.array()?);
        if attempt == 0 || attempt > MAX_RERUNS {
            return Err(GroupError::Attempt);
        }
        let prev_election_id = r.array()?;
        let prev_state = r.u8()?;
        if prev_state != 0 && state_of_code(prev_state).is_none() {
            return Err(GroupError::State);
        }
        let cause = AmendCause::from_code(r.u8()?).ok_or(GroupError::Cause)?;
        if cause == AmendCause::Failed
            && !matches!(state_of_code(prev_state), Some(ElectionState::Failed(_)))
        {
            return Err(GroupError::Cause);
        }
        let election_id = r.array()?;
        let params_digest = r.array()?;
        let urls = read_urls(&mut r, urls)?;
        r.finish()?;
        if election_id == prev_election_id {
            return Err(GroupError::DuplicateElection);
        }
        Ok(GroupAmend {
            group_id,
            manifest_digest,
            index,
            attempt,
            prev_election_id,
            prev_state,
            cause,
            election_id,
            params_digest,
            urls,
        })
    }
}

/// Signs `a` under `organizer-request/group-amend`.
pub fn sign_amend<R: CryptoRng + ?Sized>(
    a: &GroupAmend,
    sk: &UserSigningKey,
    rng: &mut R,
) -> Result<SignedGroupObject, CryptoError> {
    let bytes = a.canonical();
    let sig = sk.sign(st::GROUP_AMEND, &bytes, rng)?;
    Ok(SignedGroupObject { bytes, sig })
}

/// An amendment of the group of `m` (digest `digest`): decoded, signed by its organizer, naming
/// this group and manifest and an index inside it.
pub fn open_amend(
    obj: &SignedGroupObject,
    m: &GroupManifest,
    digest: &Digest,
    urls: UrlPolicy,
) -> Result<GroupAmend, GroupError> {
    let a = GroupAmend::decode(&obj.bytes, urls)?;
    if a.group_id != m.group_id || a.manifest_digest != *digest {
        return Err(GroupError::OtherGroup);
    }
    if a.index >= m.shard_count() {
        return Err(GroupError::Index);
    }
    if let Some(u) = a
        .urls
        .iter()
        .find(|u| !m.shards.iter().any(|s| s.urls.contains(*u)))
    {
        return Err(GroupError::ForeignHub(u.clone()));
    }
    verify_sig(&m.organizer_pk, st::GROUP_AMEND, obj)?;
    Ok(a)
}

/// Body of `organizer-request/group-result`: `group_id || manifest_digest || transcript`.
pub fn result_body(group_id: &Digest, manifest_digest: &Digest, transcript: &Digest) -> Vec<u8> {
    let mut w = Writer::with_capacity(96);
    w.raw(group_id).raw(manifest_digest).raw(transcript);
    w.finish()
}

/// The organizer's signature over a group's transcript.
pub fn sign_result<R: CryptoRng + ?Sized>(
    m: &GroupManifest,
    digest: &Digest,
    transcript: &Digest,
    sk: &UserSigningKey,
    rng: &mut R,
) -> Result<SignedGroupObject, CryptoError> {
    let bytes = result_body(&m.group_id, digest, transcript);
    let sig = sk.sign(st::GROUP_RESULT, &bytes, rng)?;
    Ok(SignedGroupObject { bytes, sig })
}

/// The transcript a signed result names, once its signature and group are checked.
pub fn open_result(
    obj: &SignedGroupObject,
    m: &GroupManifest,
    digest: &Digest,
) -> Result<Digest, GroupError> {
    let mut r = Reader::new(&obj.bytes);
    let (gid, md, transcript): (Digest, Digest, Digest) = (r.array()?, r.array()?, r.array()?);
    r.finish()?;
    if gid != m.group_id || md != *digest {
        return Err(GroupError::OtherGroup);
    }
    verify_sig(&m.organizer_pk, st::GROUP_RESULT, obj)?;
    Ok(transcript)
}

/// How a shard ends up in a group's outcome; its transcript code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShardCode {
    Covered = 0,
    Failed = 1,
    Unfinished = 2,
    Unavailable = 3,
    ClosedEarly = 4,
    Invalid = 5,
}

/// What a covered shard adds to the transcript.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoveredShard {
    pub log_head: Digest,
    pub manifest_head: Digest,
    pub counted_digest: Digest,
    pub tally: Vec<u64>,
}

/// One shard's line of the transcript: its code, every election it ran as with that
/// election's state code (0 unknown), and for a covered shard its final state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardRecord {
    pub code: ShardCode,
    pub attempts: Vec<(ElectionId, u8)>,
    pub covered: Option<CoveredShard>,
}

/// `H("group-result", manifest_digest || S × (u8(code) || u16(attempts) || attempts ×
/// (election_id || u8(state)) [|| log_head || manifest_head || counted_digest || u32(len) ||
/// len × u64(tally)]))`, the bracket for covered shards only.
pub fn group_transcript(manifest_digest: &Digest, shards: &[ShardRecord]) -> Digest {
    let mut s = HashStream::new(ht::GROUP_RESULT);
    s.update(manifest_digest);
    for r in shards {
        let n = u16::try_from(r.attempts.len()).unwrap_or(u16::MAX);
        s.update(&[r.code as u8]).update(&n.to_le_bytes());
        for (id, state) in &r.attempts {
            s.update(id).update(&[*state]);
        }
        if let (ShardCode::Covered, Some(c)) = (r.code, &r.covered) {
            let len = u32::try_from(c.tally.len()).unwrap_or(u32::MAX);
            s.update(&c.log_head)
                .update(&c.manifest_head)
                .update(&c.counted_digest)
                .update(&len.to_le_bytes());
            for v in &c.tally {
                s.update(&v.to_le_bytes());
            }
        }
    }
    s.finalize()
}

/// What a hub or a verifier finds wrong with a shard's params against its manifest entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ShardParamsFault {
    #[error("params digest is not the listed one")]
    ParamsDigest,
    #[error("organizer key differs")]
    OrganizerKey,
    #[error("census root or size differs, or the shard is not a census election")]
    Census,
    #[error("start or end differs from the group's")]
    Window,
    #[error("wardens params differ from the group's common params")]
    Common,
}

/// Checks the params of the election at `index` against the manifest and `params_digest` (the
/// listed one for an original attempt, the amendment's for a rerun); the policy part of the
/// common params is the caller's. A rerun has its own window and may add the verified flag.
pub fn check_shard_params(
    m: &GroupManifest,
    index: u16,
    params: &ElectionParams,
    params_digest: &Digest,
    original: bool,
) -> Result<(), ShardParamsFault> {
    let entry = m.shard(index).ok_or(ShardParamsFault::ParamsDigest)?;
    if params.digest() != *params_digest {
        return Err(ShardParamsFault::ParamsDigest);
    }
    if params.organizer_pk != m.organizer_pk {
        return Err(ShardParamsFault::OrganizerKey);
    }
    match params.eligibility {
        Eligibility::Census { root, size } if root == entry.census_root && size == entry.size => {}
        _ => return Err(ShardParamsFault::Census),
    }
    if original && (params.start != m.start || params.end != m.end) {
        return Err(ShardParamsFault::Window);
    }
    if !m.common.matches_params(params, original) {
        return Err(ShardParamsFault::Common);
    }
    Ok(())
}
