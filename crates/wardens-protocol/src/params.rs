//! Election parameters, identities, the trusted warden set and the census (D2, D3, D5.1-2).
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use wardens_crypto::{Digest, P, USER_PK_LEN, UserPublicKey, UserSigningKey, WardenPublicKey, h};

use crate::encoding::{Reader, Writer};
use crate::error::{DecodeError, ParamsError};
use crate::tags::{hash as ht, sig as st};
use crate::{ElectionId, VoterId, WardenId};

/// Version 2 appends [`RevoteParams`] to the canonical form. Version 1 still decodes (stored
/// elections of older releases) but no longer validates.
pub const PARAMS_VERSION: u8 = 2;
pub const MAX_NU: u8 = 16;
pub const MAX_FIELDS: u8 = 16;
pub const MAX_CENSUS: u32 = 1_000_000;
/// Largest dummy list of a verified election.
pub const MAX_DUMMIES: u32 = 1_000_000;
/// Longest epoch of a verified election, in seconds (one day).
pub const MAX_EPOCH_SECS: u32 = 24 * 3600;
/// Most dummy packages one epoch may add.
pub const MAX_EPOCH_DUMMIES: u32 = 1024;
/// Most submitted packages one epoch may take.
pub const MAX_EPOCH_INTAKE: u32 = 65_536;
/// RC2 cap until the selection proof's cross-chunk protocol is audited: logged ballot entries
/// of a verified election (the hub refuses more) and census plus dummy rows (params refuse more).
pub const MAX_SELECTION_ENTRIES: u32 = 1 << 16;
pub const MAX_SELECTION_ROWS: u32 = 1 << 20;
/// Epochs the entry budget reserves past `end`: the close flushes the waiting queue (at most 16
/// epochs' intake) and keeps epochs, with their dummies, while held packages are re-admitted.
pub const CLOSE_MARGIN_EPOCHS: u64 = 64;
/// Longest voting window `end - start`, in seconds (366 days). Bounds `end` so it always fits
/// the stores' signed 64-bit columns and cannot defer the 24 h destruction fallback forever.
pub const MAX_ELECTION_DURATION: u64 = 366 * 24 * 3600;
pub const FLAG_ALLOW_THETA_ONE: u8 = 0x01;
/// Verified mode: the hub and every warden refuse a package without a valid ballot proof, and an
/// exclusion needs a valid complaint proof (README "Verified mode").
pub const FLAG_VERIFIED: u8 = 0x02;
const KNOWN_FLAGS: u8 = FLAG_ALLOW_THETA_ONE | FLAG_VERIFIED;

/// Hidden-revote params of a verified election (README "Hidden revotes"), all zero otherwise:
/// each epoch of `epoch_secs` from `start` takes at most `max_epoch_intake` submitted packages
/// and a uniformly random `dummies_min..=dummies_max` dummy packages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevoteParams {
    /// `H("dummies", dummy_count || ids)` over the sorted dummy voter ids.
    pub dummy_root: Digest,
    pub dummy_count: u32,
    pub epoch_secs: u32,
    pub dummies_min: u32,
    pub dummies_max: u32,
    /// Submitted packages one epoch takes; a random excess is carried to the next epoch.
    pub max_epoch_intake: u32,
    /// Fewest selected entries a tally may be published for (enforced at the close).
    pub min_selected: u32,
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
    pub census_root: Digest,
    pub census_size: u32,
    pub committee: Vec<WardenId>,
    pub revotes: RevoteParams,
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

/// `census_root = H("census", census_size || id_1 || ... || id_n)`; ids sorted strictly ascending.
pub fn census_root(ids: &[VoterId]) -> Result<Digest, ParamsError> {
    let n = u32::try_from(ids.len()).map_err(|_| ParamsError::CensusSize)?;
    if n == 0 || n > MAX_CENSUS {
        return Err(ParamsError::CensusSize);
    }
    if ids.windows(2).any(|w| matches!(w, [a, b] if a >= b)) {
        return Err(ParamsError::CensusOrder);
    }
    let mut w = Writer::with_capacity(4 + ids.len() * 32);
    w.u32(n);
    for id in ids {
        w.raw(id);
    }
    Ok(h(ht::CENSUS, &[&w.finish()]))
}

/// `dummy_root = H("dummies", m || id_1 || ... || id_m)`; ids sorted strictly ascending.
pub fn dummy_root(ids: &[VoterId]) -> Result<Digest, ParamsError> {
    let m = u32::try_from(ids.len()).map_err(|_| ParamsError::Dummies)?;
    if m == 0 || m > MAX_DUMMIES {
        return Err(ParamsError::Dummies);
    }
    if ids.windows(2).any(|w| matches!(w, [a, b] if a >= b)) {
        return Err(ParamsError::DummyOrder);
    }
    let mut w = Writer::with_capacity(4 + ids.len() * 32);
    w.u32(m);
    for id in ids {
        w.raw(id);
    }
    Ok(h(ht::DUMMIES, &[&w.finish()]))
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
        let mut w =
            Writer::with_capacity(160 + self.organizer_pk.len() + 32 * self.committee.len());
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
            .var_bytes(&self.organizer_pk)
            .raw(&self.census_root)
            .u32(self.census_size);
        for id in &self.committee {
            w.raw(id);
        }
        // Version 1 params (stored by older releases) have no revote fields.
        if self.version >= 2 {
            let r = &self.revotes;
            w.raw(&r.dummy_root)
                .u32(r.dummy_count)
                .u32(r.epoch_secs)
                .u32(r.dummies_min)
                .u32(r.dummies_max)
                .u32(r.max_epoch_intake)
                .u32(r.min_selected);
        }
        w.finish()
    }

    /// Strict inverse of [`ElectionParams::canonical`]; structural checks only (see `validate`).
    pub fn decode_canonical(bytes: &[u8]) -> Result<ElectionParams, DecodeError> {
        let mut r = Reader::new(bytes);
        let version = r.u8()?;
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
        let census_root = r.array()?;
        let census_size = r.u32()?;
        let mut committee = Vec::with_capacity(usize::from(nu));
        for _ in 0..nu {
            committee.push(r.array()?);
        }
        let revotes = if version >= 2 {
            RevoteParams {
                dummy_root: r.array()?,
                dummy_count: r.u32()?,
                epoch_secs: r.u32()?,
                dummies_min: r.u32()?,
                dummies_max: r.u32()?,
                max_epoch_intake: r.u32()?,
                min_selected: r.u32()?,
            }
        } else {
            RevoteParams::default()
        };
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
            census_root,
            census_size,
            committee,
            revotes,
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

    /// `r = floor((nu + theta - 1) / 2) + 1`: the Ready messages a verified freeze carries and the
    /// acks its certificate holds. Two quorums share `2r - nu > theta - 1` wardens, so at least
    /// one honest warden, and an honest warden acks one freeze only.
    pub fn freeze_quorum(&self) -> usize {
        (usize::from(self.nu) + usize::from(self.theta).saturating_sub(1)) / 2 + 1
    }

    /// Partial sums the tally interpolates from: theta, or 2 theta - 1 in a verified election
    /// (flags multiply the ballot polynomials: degree 2(theta - 1)).
    pub fn tally_points(&self) -> u8 {
        if self.verified() {
            self.theta.saturating_mul(2).saturating_sub(1)
        } else {
            self.theta
        }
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
        if self.census_size == 0 || self.census_size > MAX_CENSUS {
            return Err(ParamsError::CensusSize);
        }
        let bound = u128::from(self.max_value) * u128::from(self.census_size);
        if bound >= u128::from(P) {
            return Err(ParamsError::TallyOverflow);
        }
        if self.start >= self.end {
            return Err(ParamsError::Window);
        }
        if self.end - self.start > MAX_ELECTION_DURATION || self.end > i64::MAX as u64 {
            return Err(ParamsError::Duration);
        }
        if let Some(t) = now
            && self.end <= t
        {
            return Err(ParamsError::Expired);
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
        self.validate_revotes()?;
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

    /// Verified elections need `nu >= 3 theta - 2` (2 theta - 1 sums at the tally with theta - 1
    /// wardens withholding) and real epoch and dummy params; any other has them all zero.
    fn validate_revotes(&self) -> Result<(), ParamsError> {
        let r = &self.revotes;
        if !self.verified() {
            return if *r == RevoteParams::default() {
                Ok(())
            } else {
                Err(ParamsError::Revotes)
            };
        }
        if u32::from(self.nu) + 2 < 3 * u32::from(self.theta) {
            return Err(ParamsError::LivenessMargin);
        }
        if r.dummy_count == 0 || r.dummy_count > MAX_DUMMIES {
            return Err(ParamsError::Dummies);
        }
        if self.census_size.saturating_add(r.dummy_count) > MAX_SELECTION_ROWS {
            return Err(ParamsError::SelectionCap);
        }
        if r.epoch_secs == 0 || r.epoch_secs > MAX_EPOCH_SECS {
            return Err(ParamsError::Epoch);
        }
        // At least one dummy: every epoch emits a batch, so its existence says nothing. A fixed
        // count would make each batch's real count public.
        if r.dummies_min == 0 || r.dummies_min >= r.dummies_max || r.dummies_max > MAX_EPOCH_DUMMIES
        {
            return Err(ParamsError::Epoch);
        }
        if r.max_epoch_intake == 0 || r.max_epoch_intake > MAX_EPOCH_INTAKE {
            return Err(ParamsError::Epoch);
        }
        if self.entry_capacity_needed() > u64::from(MAX_SELECTION_ENTRIES) {
            return Err(ParamsError::EntryCapacity);
        }
        if r.min_selected == 0 || r.min_selected > self.census_size {
            return Err(ParamsError::MinSelected);
        }
        Ok(())
    }

    /// Entries the election can log at most: every epoch of the voting window and
    /// [`CLOSE_MARGIN_EPOCHS`] after it, each taking its full intake and its most dummies. Keeping
    /// it within `MAX_SELECTION_ENTRIES` means the entry cap can never end revoting (H1).
    pub fn entry_capacity_needed(&self) -> u64 {
        let r = &self.revotes;
        let len = u64::from(r.epoch_secs.max(1));
        let epochs = self.end.saturating_sub(self.start).div_ceil(len) + CLOSE_MARGIN_EPOCHS;
        epochs.saturating_mul(u64::from(r.max_epoch_intake) + u64::from(r.dummies_max))
    }

    /// [`Self::entry_capacity_needed`] for a hub whose close keeps epochs for up to
    /// `close_wait_secs` (its `tally_deadline`): epochs past the margin log only their dummies,
    /// as the queue is flushed within it.
    pub fn entry_capacity_with_close(&self, close_wait_secs: u64) -> u64 {
        let r = &self.revotes;
        let close = close_wait_secs.div_ceil(u64::from(r.epoch_secs.max(1))) + 1;
        let extra = close.saturating_sub(CLOSE_MARGIN_EPOCHS);
        self.entry_capacity_needed()
            .saturating_add(extra.saturating_mul(u64::from(r.dummies_max)))
    }

    /// Both lists against their roots and no id in both (RH6): one walk over the sorted lists.
    pub fn check_rolls(&self, census: &[VoterId], dummies: &[VoterId]) -> Result<(), ParamsError> {
        self.check_census(census)?;
        if !self.verified() {
            return if dummies.is_empty() {
                Ok(())
            } else {
                Err(ParamsError::DummyMismatch)
            };
        }
        self.check_dummies(dummies)?;
        let (mut c, mut d) = (census.iter().peekable(), dummies.iter().peekable());
        while let (Some(a), Some(b)) = (c.peek(), d.peek()) {
            match a.cmp(b) {
                core::cmp::Ordering::Less => {
                    c.next();
                }
                core::cmp::Ordering::Greater => {
                    d.next();
                }
                core::cmp::Ordering::Equal => return Err(ParamsError::DummyInCensus),
            }
        }
        Ok(())
    }

    /// Checks a dummy list against `dummy_root` / `dummy_count` (verified elections).
    pub fn check_dummies(&self, ids: &[VoterId]) -> Result<(), ParamsError> {
        if u32::try_from(ids.len()).ok() != Some(self.revotes.dummy_count) {
            return Err(ParamsError::DummyMismatch);
        }
        if dummy_root(ids)? != self.revotes.dummy_root {
            return Err(ParamsError::DummyMismatch);
        }
        Ok(())
    }

    /// Verifies the organizer's `organizer-request/create` signature over `canonical(params)`.
    pub fn verify_create_sig(&self, sig: &[u8]) -> Result<(), ParamsError> {
        let pk = UserPublicKey::from_bytes(&self.organizer_pk).map_err(ParamsError::Signature)?;
        pk.verify(st::CREATE, &self.canonical(), sig)
            .map_err(ParamsError::Signature)
    }

    /// Verifies the organizer's `organizer-request/close` signature over `election_id`.
    pub fn verify_close_sig(&self, sig: &[u8]) -> Result<(), ParamsError> {
        let pk = UserPublicKey::from_bytes(&self.organizer_pk).map_err(ParamsError::Signature)?;
        pk.verify(st::CLOSE, &self.election_id, sig)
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

    /// Checks a census list against `census_root` / `census_size` (D2, D5.2).
    pub fn check_census(&self, ids: &[VoterId]) -> Result<(), ParamsError> {
        if u32::try_from(ids.len()).ok() != Some(self.census_size) {
            return Err(ParamsError::CensusMismatch);
        }
        if census_root(ids)? != self.census_root {
            return Err(ParamsError::CensusMismatch);
        }
        Ok(())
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

/// Organizer helper: signs `election_id` with tag `organizer-request/close`.
pub fn sign_close<R: rand_core::CryptoRng + ?Sized>(
    election_id: &ElectionId,
    sk: &UserSigningKey,
    rng: &mut R,
) -> Result<Vec<u8>, wardens_crypto::CryptoError> {
    sk.sign(st::CLOSE, election_id, rng)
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
