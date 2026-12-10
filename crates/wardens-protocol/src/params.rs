//! Election parameters, identities, the trusted warden set, eligibility and the census (D2, D3,
//! D5.1-2).
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use wardens_crypto::lattice::BOUND;
use wardens_crypto::{
    Digest, HashStream, P, USER_PK_LEN, UserPublicKey, UserSigningKey, WardenPublicKey, h,
};

use crate::credential::CspPublicKey;
use crate::encoding::{Reader, Writer};
use crate::error::{DecodeError, ParamsError};
use crate::package::CLOCK_SKEW;
use crate::tags::{hash as ht, sig as st};
use crate::{ElectionId, VoterId, WardenId};

/// Version 5 implies lattice profile 0x01 (`wardens_crypto::lattice::PROFILE_ID`).
pub const PARAMS_VERSION: u8 = 5;
pub const MAX_NU: u8 = 16;
pub const MAX_FIELDS: u8 = 64;
// Each field (unverified) or lane (verified) is one `t1` coefficient.
const _: () = assert!(MAX_FIELDS as usize == wardens_crypto::lattice::MAX_LANES);
pub const MAX_CENSUS: u32 = 1_000_000;
// Every aggregate's norm bound `count·127` stays below `(p − 1)/2` and fits its i32 encoding.
const _: () = assert!((MAX_CENSUS as u64) * (BOUND as u64) < (P - 1) / 2);
const _: () = assert!((MAX_CENSUS as u64) * (BOUND as u64) <= i32::MAX as u64);
/// Largest eligibility weight, of a census entry or a CSP credential; keeps every weight within
/// the stores' signed 64-bit columns.
pub const MAX_CENSUS_WEIGHT: u64 = u32::MAX as u64;
/// Longest voting window `end - start`, and at creation the furthest `end` from now, in seconds
/// (366 days). Keeps `end` within the stores' signed 64-bit columns and the 24 h destruction
/// fallback from being deferred by a far-future window.
pub const MAX_ELECTION_DURATION: u64 = 366 * 24 * 3600;
/// Seconds after `end` (or an earlier close) by which every warden destroys its seed, and past
/// which no hub tally deadline, extended or not, may run: one constant, so hub and wardens never
/// disagree (SPEC.md "Secret lifecycle").
pub const MAX_TALLY_DEADLINE: u64 = 24 * 3600;
pub const FLAG_ALLOW_THETA_ONE: u8 = 0x01;
/// Verified mode: the hub and every warden refuse a package without a valid ballot proof, and an
/// exclusion needs a valid complaint proof (SPEC.md "Verified mode").
pub const FLAG_VERIFIED: u8 = 0x02;
const KNOWN_FLAGS: u8 = FLAG_ALLOW_THETA_ONE | FLAG_VERIFIED;

/// Canonical tag of [`Eligibility::Census`].
pub const ELIGIBILITY_CENSUS: u8 = 0x01;
/// Canonical tag of [`Eligibility::Csp`].
pub const ELIGIBILITY_CSP: u8 = 0x02;

/// Who may vote (SPEC.md "Eligibility"). Both modes bound the distinct voters to the voter cap.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Eligibility {
    /// A closed census fixed at creation: `census_root` over `size` entries.
    Census { root: Digest, size: u32 },
    /// Open: a ballot carries a credential of `csp_pk`; at most `max_voters` distinct voters.
    Csp {
        csp_pk: CspPublicKey,
        max_voters: u32,
    },
}

/// `ElectionParams` (D2). Signed by the organizer as `canonical(params)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElectionParams {
    pub version: u8,
    pub election_id: ElectionId,
    pub organizer_nonce: [u8; 32],
    pub nu: u8,
    pub theta: u8,
    pub quorum_q: u8,
    pub num_fields: u8,
    pub max_value: u64,
    pub start: u64,
    pub end: u64,
    pub flags: u8,
    pub organizer_pk: Vec<u8>,
    pub eligibility: Eligibility,
    /// Digest of the ballot rules a validator enforces, opaque here: the organizer signs one set
    /// of rules per election, and a [`crate::validator::BallotValidator`] refuses any other.
    pub ballot_rules: Digest,
    pub committee: Vec<WardenId>,
}

/// `warden_id = H("warden-id", slh_pk)`.
pub fn warden_id(pk: &WardenPublicKey) -> WardenId {
    h(ht::WARDEN_ID, &[pk.as_bytes()])
}

/// `voter_id = H("voter-id", mldsa_pk)`.
pub fn voter_id(mldsa_pk: &[u8]) -> VoterId {
    h(ht::VOTER_ID, &[mldsa_pk])
}

/// `election_id = H("election-id", len || organizer_pk || organizer_nonce)`.
pub fn compute_election_id(organizer_pk: &[u8], organizer_nonce: &[u8; 32]) -> ElectionId {
    let mut w = Writer::with_capacity(4 + organizer_pk.len() + 32);
    w.var_bytes(organizer_pk).raw(organizer_nonce);
    h(ht::ELECTION_ID, &[&w.finish()])
}

/// One census entry (D2): a voter and its public weight, in `1..=MAX_CENSUS_WEIGHT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CensusEntry {
    pub voter_id: VoterId,
    pub weight: u64,
}

impl CensusEntry {
    /// An entry of weight 1, as every entry of an unverified election.
    pub fn unit(voter_id: VoterId) -> CensusEntry {
        CensusEntry {
            voter_id,
            weight: 1,
        }
    }
}

/// `census_root = H("census", census_size || id_1 || w_1 || ... || id_n || w_n)`, weights u64
/// LE; ids sorted strictly ascending, every weight in `1..=MAX_CENSUS_WEIGHT`.
pub fn census_root(entries: &[CensusEntry]) -> Result<Digest, ParamsError> {
    let n = u32::try_from(entries.len()).map_err(|_| ParamsError::CensusSize)?;
    if n == 0 || n > MAX_CENSUS {
        return Err(ParamsError::CensusSize);
    }
    if entries
        .windows(2)
        .any(|w| matches!(w, [a, b] if a.voter_id >= b.voter_id))
    {
        return Err(ParamsError::CensusOrder);
    }
    if entries
        .iter()
        .any(|e| e.weight == 0 || e.weight > MAX_CENSUS_WEIGHT)
    {
        return Err(ParamsError::CensusWeight);
    }
    // Streamed, so there is no 40 MB intermediate at 10^6 voters.
    let mut hasher = HashStream::new(ht::CENSUS);
    hasher.update(&n.to_le_bytes());
    for e in entries {
        hasher.update(&e.voter_id).update(&e.weight.to_le_bytes());
    }
    Ok(hasher.finalize())
}

/// A census as a lookup from voter id to weight. Build it only from a list that passed
/// [`ElectionParams::check_census`]. Sorted by id for a binary search, so it holds 40 bytes an
/// entry and no hash table's spare capacity.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Census(Vec<(VoterId, u64)>);

impl Census {
    /// A repeated id keeps its last weight, as a map insert would.
    pub fn new(entries: impl IntoIterator<Item = CensusEntry>) -> Census {
        let mut v: Vec<(VoterId, u64)> = entries
            .into_iter()
            .map(|e| (e.voter_id, e.weight))
            .collect();
        // Stable, and linear on a checked census, which is sorted already.
        v.sort_by_key(|e| e.0);
        v.reverse();
        v.dedup_by(|a, b| a.0 == b.0);
        v.reverse();
        v.shrink_to_fit();
        Census(v)
    }

    /// The voter's weight, `None` outside the census.
    pub fn weight(&self, id: &VoterId) -> Option<u64> {
        let i = self.0.binary_search_by(|(v, _)| v.cmp(id)).ok()?;
        self.0.get(i).map(|(_, w)| *w)
    }
}

/// The locally configured trusted warden set (D2 "Trust anchor"). Never loaded from the hub.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustedWardens {
    keys: BTreeMap<WardenId, WardenPublicKey>,
}

impl TrustedWardens {
    /// Builds the set from public keys; ids are computed here, so an id always matches its key.
    pub fn from_public_keys(
        keys: impl IntoIterator<Item = WardenPublicKey>,
    ) -> Result<TrustedWardens, ParamsError> {
        let mut map = BTreeMap::new();
        for pk in keys {
            if map.insert(warden_id(&pk), pk).is_some() {
                return Err(ParamsError::DuplicateKey);
            }
        }
        Ok(TrustedWardens { keys: map })
    }

    pub fn get(&self, id: &WardenId) -> Option<&WardenPublicKey> {
        self.keys.get(id)
    }

    pub fn contains(&self, id: &WardenId) -> bool {
        self.keys.contains_key(id)
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&WardenId, &WardenPublicKey)> {
        self.keys.iter()
    }
}

impl ElectionParams {
    /// `canonical(params)` (D3 table).
    pub fn canonical(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(
            192 + USER_PK_LEN + self.organizer_pk.len() + 32 * self.committee.len(),
        );
        w.u8(self.version)
            .raw(&self.election_id)
            .raw(&self.organizer_nonce)
            .u8(self.nu)
            .u8(self.theta)
            .u8(self.quorum_q)
            .u8(self.num_fields)
            .u64(self.max_value)
            .u64(self.start)
            .u64(self.end)
            .u8(self.flags)
            .var_bytes(&self.organizer_pk);
        match &self.eligibility {
            Eligibility::Census { root, size } => {
                w.u8(ELIGIBILITY_CENSUS).raw(root).u32(*size);
            }
            Eligibility::Csp { csp_pk, max_voters } => {
                w.u8(ELIGIBILITY_CSP)
                    .raw(csp_pk.as_bytes())
                    .u32(*max_voters);
            }
        }
        w.raw(&self.ballot_rules);
        for id in &self.committee {
            w.raw(id);
        }
        w.finish()
    }

    /// Strict inverse of [`ElectionParams::canonical`]; structural checks only (see `validate`).
    pub fn decode_canonical(bytes: &[u8]) -> Result<ElectionParams, DecodeError> {
        let mut r = Reader::new(bytes);
        let version = r.u8()?;
        if version != PARAMS_VERSION {
            return Err(DecodeError::InvalidValue("version"));
        }
        let election_id = r.array()?;
        let organizer_nonce = r.array()?;
        let nu = r.u8()?;
        if nu == 0 || nu > MAX_NU {
            return Err(DecodeError::InvalidValue("nu"));
        }
        let theta = r.u8()?;
        let quorum_q = r.u8()?;
        let num_fields = r.u8()?;
        let max_value = r.u64()?;
        let start = r.u64()?;
        let end = r.u64()?;
        let flags = r.u8()?;
        let organizer_pk = r.var_bytes(USER_PK_LEN)?.to_vec();
        let eligibility = match r.u8()? {
            ELIGIBILITY_CENSUS => Eligibility::Census {
                root: r.array()?,
                size: r.u32()?,
            },
            ELIGIBILITY_CSP => Eligibility::Csp {
                csp_pk: CspPublicKey::from_bytes(r.take(USER_PK_LEN)?)
                    .map_err(|_| DecodeError::InvalidValue("csp_pk"))?,
                max_voters: r.u32()?,
            },
            _ => return Err(DecodeError::InvalidValue("eligibility tag")),
        };
        let ballot_rules = r.array()?;
        let mut committee = Vec::with_capacity(usize::from(nu));
        for _ in 0..nu {
            committee.push(r.array()?);
        }
        r.finish()?;
        Ok(ElectionParams {
            version,
            election_id,
            organizer_nonce,
            nu,
            theta,
            quorum_q,
            num_fields,
            max_value,
            start,
            end,
            flags,
            organizer_pk,
            eligibility,
            ballot_rules,
            committee,
        })
    }

    /// `params_digest = H("params", canonical(params))`.
    pub fn digest(&self) -> Digest {
        h(ht::PARAMS, &[&self.canonical()])
    }

    pub fn allow_theta_one(&self) -> bool {
        self.flags & FLAG_ALLOW_THETA_ONE != 0
    }

    pub fn verified(&self) -> bool {
        self.flags & FLAG_VERIFIED != 0
    }

    /// The voter cap `N`: at most this many distinct voter ids enter the log (census size or
    /// `max_voters`).
    pub fn voter_cap(&self) -> u32 {
        match &self.eligibility {
            Eligibility::Census { size, .. } => *size,
            Eligibility::Csp { max_voters, .. } => *max_voters,
        }
    }

    /// The election's CSP key in CSP mode, `None` in census mode.
    pub fn csp_key(&self) -> Option<&CspPublicKey> {
        match &self.eligibility {
            Eligibility::Census { .. } => None,
            Eligibility::Csp { csp_pk, .. } => Some(csp_pk),
        }
    }

    /// `r = floor((nu + theta - 1) / 2) + 1`: the Ready messages a verified freeze carries and the
    /// acks its certificate holds. Two quorums share `2r - nu > theta - 1` wardens, so at least
    /// one honest warden, and an honest warden acks one freeze only.
    pub fn freeze_quorum(&self) -> usize {
        (usize::from(self.nu) + usize::from(self.theta).saturating_sub(1)) / 2 + 1
    }

    /// 1-based committee index of `id`.
    pub fn index_of(&self, id: &WardenId) -> Option<u8> {
        let pos = self.committee.iter().position(|c| c == id)?;
        u8::try_from(pos + 1).ok()
    }

    /// Committee member at 1-based `index`.
    pub fn member(&self, index: u8) -> Option<&WardenId> {
        self.committee.get(usize::from(index).checked_sub(1)?)
    }

    /// D2 validation. `now = Some(t)` adds the creation-time check `end > t`.
    pub fn validate(&self, trusted: &TrustedWardens, now: Option<u64>) -> Result<(), ParamsError> {
        if self.version != PARAMS_VERSION {
            return Err(ParamsError::Version);
        }
        if self.nu == 0 || self.nu > MAX_NU {
            return Err(ParamsError::Nu);
        }
        if self.theta == 0 || self.theta > self.nu {
            return Err(ParamsError::Theta);
        }
        if self.theta == 1 && !self.allow_theta_one() {
            return Err(ParamsError::ThetaOneNotAllowed);
        }
        if self.quorum_q < self.theta || self.quorum_q > self.nu {
            return Err(ParamsError::Quorum);
        }
        if self.num_fields == 0 || self.num_fields > MAX_FIELDS {
            return Err(ParamsError::NumFields);
        }
        if self.flags & !KNOWN_FLAGS != 0 {
            return Err(ParamsError::Flags);
        }
        if self.max_value == 0 {
            return Err(ParamsError::MaxValue);
        }
        let cap = self.voter_cap();
        if cap == 0 || cap > MAX_CENSUS {
            return Err(ParamsError::VoterCap);
        }
        let bound = u128::from(self.max_value) * u128::from(cap);
        if bound >= u128::from(P) {
            return Err(ParamsError::TallyOverflow);
        }
        if self.start >= self.end {
            return Err(ParamsError::Window);
        }
        // Every `cast_at` in the window, up to `end + CLOCK_SKEW`, fits the i64 the stores keep,
        // so every party ranks the same values (SPEC.md "Ballot order").
        let latest = self.end.saturating_add(crate::package::CLOCK_SKEW);
        if self.end - self.start > MAX_ELECTION_DURATION || latest > i64::MAX as u64 {
            return Err(ParamsError::Duration);
        }
        if let Some(t) = now {
            if self.end <= t {
                return Err(ParamsError::Expired);
            }
            // A far-future `start` would hold the election open past the destruction fallback.
            if self.end > t.saturating_add(MAX_ELECTION_DURATION) {
                return Err(ParamsError::Duration);
            }
        }
        if self.organizer_pk.len() != USER_PK_LEN {
            return Err(ParamsError::OrganizerKey);
        }
        if compute_election_id(&self.organizer_pk, &self.organizer_nonce) != self.election_id {
            return Err(ParamsError::ElectionId);
        }
        if self.committee.len() != usize::from(self.nu) {
            return Err(ParamsError::CommitteeSize);
        }
        let mut ids = BTreeSet::new();
        let mut keys = BTreeSet::new();
        for id in &self.committee {
            if !ids.insert(*id) {
                return Err(ParamsError::DuplicateMember);
            }
            let pk = trusted.get(id).ok_or(ParamsError::UntrustedWarden)?;
            if !keys.insert(*pk.as_bytes()) {
                return Err(ParamsError::DuplicateKey);
            }
        }
        Ok(())
    }

    /// Verifies the organizer's `organizer-request/create` signature over `canonical(params)`.
    pub fn verify_create_sig(&self, sig: &[u8]) -> Result<(), ParamsError> {
        let pk = UserPublicKey::from_bytes(&self.organizer_pk).map_err(ParamsError::Signature)?;
        pk.verify(st::CREATE, &self.canonical(), sig)
            .map_err(ParamsError::Signature)
    }

    /// Verifies the organizer's close (SPEC.md "Close"): `issued_at` from `start` on, at most
    /// `CLOCK_SKEW` ahead of `now` when a clock is given, and the `organizer-request/close-at`
    /// signature over [`close_body`]. A close signed before `start` is never valid.
    pub fn verify_close(&self, close: &SignedClose, now: Option<u64>) -> Result<(), ParamsError> {
        if close.issued_at < self.start
            || now.is_some_and(|t| close.issued_at > t.saturating_add(CLOCK_SKEW))
        {
            return Err(ParamsError::CloseTime);
        }
        let pk = UserPublicKey::from_bytes(&self.organizer_pk).map_err(ParamsError::Signature)?;
        let body = close_body(&self.election_id, close.issued_at);
        pk.verify(st::CLOSE_AT, &body, &close.sig)
            .map_err(ParamsError::Signature)
    }

    /// Verifies the organizer's `organizer-request/extend` signature over `election_id ||
    /// tally_deadline` (unix seconds).
    pub fn verify_extend_sig(&self, tally_deadline: u64, sig: &[u8]) -> Result<(), ParamsError> {
        let pk = UserPublicKey::from_bytes(&self.organizer_pk).map_err(ParamsError::Signature)?;
        pk.verify(
            st::EXTEND,
            &extend_body(&self.election_id, tally_deadline),
            sig,
        )
        .map_err(ParamsError::Signature)
    }

    /// Checks a census list against the census root and size (D2, D5.2); a CSP election has
    /// no census. An unverified election has no proof that could bind a weight, so every weight
    /// there must be 1.
    pub fn check_census(&self, entries: &[CensusEntry]) -> Result<(), ParamsError> {
        let Eligibility::Census { root, size } = &self.eligibility else {
            return Err(ParamsError::CensusMismatch);
        };
        if u32::try_from(entries.len()).ok() != Some(*size) {
            return Err(ParamsError::CensusMismatch);
        }
        if !self.verified() && entries.iter().any(|e| e.weight != 1) {
            return Err(ParamsError::CensusWeight);
        }
        if census_root(entries)? != *root {
            return Err(ParamsError::CensusMismatch);
        }
        Ok(())
    }

    /// The census an election is created with, at the hub and in each warden's ceremony: none in
    /// CSP mode, else [`Self::check_census`]; and no weight above `max_weight`, the most the
    /// election's ballot proofs carry.
    pub fn check_creation_census(
        &self,
        entries: &[CensusEntry],
        max_weight: Option<u64>,
    ) -> Result<(), ParamsError> {
        match self.eligibility {
            Eligibility::Csp { .. } if !entries.is_empty() => Err(ParamsError::CensusMismatch),
            Eligibility::Csp { .. } => Ok(()),
            Eligibility::Census { .. } => self.check_census(entries),
        }?;
        match max_weight {
            Some(m) if entries.iter().any(|e| e.weight > m) => Err(ParamsError::AboveMaxWeight(m)),
            _ => Ok(()),
        }
    }
}

/// Parses a warden list file: one `<slh_pk hex (64 chars)> <display name>` per line; blank
/// lines and lines starting with `#` are ignored. Used for the hub registry (admin config) and
/// for every client's local `TrustedWardens` (D2 "Trust anchor"); never fetched from the hub.
pub fn parse_warden_list(text: &str) -> Result<Vec<(WardenPublicKey, String)>, DecodeError> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (hex, name) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(DecodeError::InvalidValue("warden public key hex"));
        }
        let mut pk = [0u8; 32];
        for (o, i) in pk.iter_mut().zip((0..64).step_by(2)) {
            let byte = hex
                .get(i..i + 2)
                .ok_or(DecodeError::InvalidValue("warden public key hex"))?;
            *o = u8::from_str_radix(byte, 16)
                .map_err(|_| DecodeError::InvalidValue("warden public key hex"))?;
        }
        let pk = WardenPublicKey::from_bytes(&pk)
            .map_err(|_| DecodeError::InvalidValue("warden public key"))?;
        out.push((pk, name.trim().to_string()));
    }
    Ok(out)
}

/// Organizer helper: signs `canonical(params)` with tag `organizer-request/create`.
pub fn sign_create<R: rand_core::CryptoRng + ?Sized>(
    params: &ElectionParams,
    sk: &UserSigningKey,
    rng: &mut R,
) -> Result<Vec<u8>, wardens_crypto::CryptoError> {
    sk.sign(st::CREATE, &params.canonical(), rng)
}

/// An organizer's signed close request, as the hub forwards it to wardens.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedClose {
    /// When the organizer signed it, unix seconds.
    pub issued_at: u64,
    pub sig: Vec<u8>,
}

/// Body of tag `organizer-request/close-at`: `election_id || issued_at` (u64, unix seconds).
pub fn close_body(election_id: &ElectionId, issued_at: u64) -> Vec<u8> {
    let mut w = Writer::with_capacity(40);
    w.raw(election_id).u64(issued_at);
    w.finish()
}

/// Organizer helper: signs the close of `election_id` issued at `issued_at` (unix seconds).
pub fn sign_close<R: rand_core::CryptoRng + ?Sized>(
    election_id: &ElectionId,
    issued_at: u64,
    sk: &UserSigningKey,
    rng: &mut R,
) -> Result<SignedClose, wardens_crypto::CryptoError> {
    let sig = sk.sign(st::CLOSE_AT, &close_body(election_id, issued_at), rng)?;
    Ok(SignedClose { issued_at, sig })
}

/// Body of tag `organizer-request/extend`: `election_id || tally_deadline` (u64, unix seconds).
pub fn extend_body(election_id: &ElectionId, tally_deadline: u64) -> Vec<u8> {
    let mut w = Writer::with_capacity(40);
    w.raw(election_id).u64(tally_deadline);
    w.finish()
}

/// Organizer helper: signs a new `tally_deadline` (unix seconds) for `election_id`.
pub fn sign_extend<R: rand_core::CryptoRng + ?Sized>(
    election_id: &ElectionId,
    tally_deadline: u64,
    sk: &UserSigningKey,
    rng: &mut R,
) -> Result<Vec<u8>, wardens_crypto::CryptoError> {
    sk.sign(st::EXTEND, &extend_body(election_id, tally_deadline), rng)
}
