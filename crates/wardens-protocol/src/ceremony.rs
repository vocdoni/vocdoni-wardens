//! Key ceremony (D2 per-election keys, D5): warden keys, key sets and their verification.
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use wardens_crypto::{
    Ciphertext, Digest, EK_LEN, EncapsKey, KemDecapsKey, KemSeed, WardenSigningKey, flag_key,
    flag_tag, h, h_secret,
};
use zeroize::Zeroizing;

use crate::ElectionId;
use crate::batch::log_head_genesis;
use crate::encoding::Writer;
use crate::error::CeremonyError;
use crate::params::{ElectionParams, TrustedWardens};
use crate::tags::{hash as ht, sig as st};

/// `g_i = H("seed-commit", election_id || i || rho_i)`.
pub fn seed_commit(election_id: &ElectionId, index: u8, seed: &KemSeed) -> Digest {
    h_secret(ht::SEED_COMMIT, &[election_id, &[index], seed.as_bytes()])
}

/// Constant-time check that `seed` opens the published commitment `g` of warden `index`.
pub fn seed_matches_commit(
    election_id: &ElectionId,
    index: u8,
    seed: &KemSeed,
    g: &Digest,
) -> bool {
    bool::from(seed_commit(election_id, index, seed).ct_eq(g))
}

/// Body of tag `key-ceremony`: `election_id || params_digest || i || ek_i || g_i`.
pub fn key_ceremony_body(
    election_id: &ElectionId,
    params_digest: &Digest,
    index: u8,
    ek: &[u8],
    g: &Digest,
) -> Vec<u8> {
    let mut w = Writer::with_capacity(32 + 32 + 1 + EK_LEN + 32);
    w.raw(election_id)
        .raw(params_digest)
        .u8(index)
        .raw(ek)
        .raw(g);
    w.finish()
}

/// `WardenElectionKey {election_id, i, ek_i, g_i, sig}` (D5.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WardenElectionKey {
    pub election_id: ElectionId,
    pub index: u8,
    pub ek: Vec<u8>,
    pub g: Digest,
    pub sig: Vec<u8>,
}

impl WardenElectionKey {
    /// Warden side: derive `ek_i` from `rho_i`, commit to the seed and sign.
    pub fn create<R: rand_core::CryptoRng + ?Sized>(
        params: &ElectionParams,
        index: u8,
        seed: &KemSeed,
        sk: &WardenSigningKey,
        rng: &mut R,
    ) -> Result<WardenElectionKey, CeremonyError> {
        let ek = KemDecapsKey::from_seed(seed).encaps_key().to_bytes();
        let g = seed_commit(&params.election_id, index, seed);
        let body = key_ceremony_body(&params.election_id, &params.digest(), index, &ek, &g);
        let sig = sk
            .sign(st::KEY_CEREMONY, &body, rng)
            .map_err(CeremonyError::Signature)?;
        Ok(WardenElectionKey {
            election_id: params.election_id,
            index,
            ek,
            g,
            sig,
        })
    }

    /// D5.4 / D5.5: signer is `committee[i-1]` (looked up in `trusted`), `ek_i` passes FIPS 203.
    pub fn verify(
        &self,
        params: &ElectionParams,
        params_digest: &Digest,
        trusted: &TrustedWardens,
    ) -> Result<EncapsKey, CeremonyError> {
        if self.election_id != params.election_id {
            return Err(CeremonyError::WrongElection(self.election_id));
        }
        let member = params
            .member(self.index)
            .ok_or(CeremonyError::BadIndex(self.index))?;
        let pk = trusted.get(member).ok_or(CeremonyError::UntrustedSigner)?;
        let ek = EncapsKey::from_bytes(&self.ek).map_err(CeremonyError::EncapsKey)?;
        let body = key_ceremony_body(
            &self.election_id,
            params_digest,
            self.index,
            &self.ek,
            &self.g,
        );
        pk.verify(st::KEY_CEREMONY, &body, &self.sig)
            .map_err(CeremonyError::Signature)?;
        Ok(ek)
    }
}

/// `ElectionKeySet {params, keys[nu]}` (D5.4), keys ordered by index 1..=nu.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElectionKeySet {
    pub params: ElectionParams,
    pub keys: Vec<WardenElectionKey>,
}

/// `key_set_digest = H("key-set-digest", params_digest || for i in 1..nu: ek_i || g_i)`.
pub fn key_set_digest(params_digest: &Digest, keys: &[WardenElectionKey]) -> Digest {
    let mut w = Writer::with_capacity(32 + keys.len() * (EK_LEN + 32));
    w.raw(params_digest);
    for k in keys {
        w.raw(&k.ek).raw(&k.g);
    }
    h(ht::KEY_SET_DIGEST, &[&w.finish()])
}

/// A key set that passed D5.5; the only input `build_package` accepts.
#[derive(Clone, Debug)]
pub struct VerifiedKeySet {
    pub params: ElectionParams,
    pub params_digest: Digest,
    pub key_set_digest: Digest,
    pub genesis: Digest,
    pub eks: Vec<EncapsKey>,
}

impl ElectionKeySet {
    /// D5.5: recompute `election_id`, `params_digest`, `key_set_digest`; committee trusted and
    /// distinct; every key signature and `ek_i` check. `now` is passed to D2 validation.
    pub fn verify(
        &self,
        trusted: &TrustedWardens,
        now: Option<u64>,
    ) -> Result<VerifiedKeySet, CeremonyError> {
        self.params.validate(trusted, now)?;
        if self.keys.len() != usize::from(self.params.nu) {
            return Err(CeremonyError::KeyCount);
        }
        let params_digest = self.params.digest();
        let mut eks = Vec::with_capacity(self.keys.len());
        for (pos, key) in self.keys.iter().enumerate() {
            if usize::from(key.index) != pos + 1 {
                return Err(CeremonyError::BadIndex(key.index));
            }
            eks.push(key.verify(&self.params, &params_digest, trusted)?);
        }
        let ksd = key_set_digest(&params_digest, &self.keys);
        Ok(VerifiedKeySet {
            genesis: log_head_genesis(&self.params.election_id, &params_digest, &ksd),
            params: self.params.clone(),
            params_digest,
            key_set_digest: ksd,
            eks,
        })
    }
}

/// Body of tag `flag-key`: `election_id || params_digest || i || hf_i`.
pub fn flag_key_body(
    election_id: &ElectionId,
    params_digest: &Digest,
    index: u8,
    tag: &Digest,
) -> Vec<u8> {
    let mut w = Writer::with_capacity(32 + 32 + 1 + 32);
    w.raw(election_id).raw(params_digest).u8(index).raw(tag);
    w.finish()
}

/// Warden side of the flag-key ceremony: `Kf_i` from decapsulating `ct` with this election's
/// key, if its tag is `tag` (constant time). Hub side: [`wardens_crypto::flag_key`] of the
/// encapsulation's shared secret.
pub fn open_flag_key(
    params: &ElectionParams,
    index: u8,
    seed: &KemSeed,
    ct: &[u8],
    tag: &Digest,
) -> Option<Zeroizing<Digest>> {
    let ct = Ciphertext::from_slice(ct).ok()?;
    let ss = KemDecapsKey::from_seed(seed).decaps(&ct);
    let kf = flag_key(index, &ss, &params.election_id);
    bool::from(flag_tag(index, &kf).ct_eq(tag)).then_some(kf)
}

/// A warden's signed acceptance of its flag-key tag `hf_i` (hidden revotes spec, "Selection
/// proof"): it decapsulated `Kf_i` and the tag matched. Published in the election info.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlagKeyAck {
    pub election_id: ElectionId,
    pub index: u8,
    pub tag: Digest,
    pub sig: Vec<u8>,
}

impl FlagKeyAck {
    pub fn create<R: rand_core::CryptoRng + ?Sized>(
        params: &ElectionParams,
        index: u8,
        tag: Digest,
        sk: &WardenSigningKey,
        rng: &mut R,
    ) -> Result<FlagKeyAck, CeremonyError> {
        let body = flag_key_body(&params.election_id, &params.digest(), index, &tag);
        let sig = sk
            .sign(st::FLAG_KEY, &body, rng)
            .map_err(CeremonyError::Signature)?;
        Ok(FlagKeyAck {
            election_id: params.election_id,
            index,
            tag,
            sig,
        })
    }

    /// Signer is `committee[index-1]` in `trusted`, over this election's params.
    pub fn verify(
        &self,
        params: &ElectionParams,
        trusted: &TrustedWardens,
    ) -> Result<(), CeremonyError> {
        if self.election_id != params.election_id {
            return Err(CeremonyError::WrongElection(self.election_id));
        }
        let member = params
            .member(self.index)
            .ok_or(CeremonyError::BadIndex(self.index))?;
        let pk = trusted.get(member).ok_or(CeremonyError::UntrustedSigner)?;
        let body = flag_key_body(&self.election_id, &params.digest(), self.index, &self.tag);
        pk.verify(st::FLAG_KEY, &body, &self.sig)
            .map_err(CeremonyError::Signature)
    }
}
