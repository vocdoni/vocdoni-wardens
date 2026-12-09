//! CSP credentials (SPEC.md "Credentials (CSP)"): the election's CSP key signs `eid || voter_id ||
//! weight` with ML-DSA-65, tag `csp-credential`, an empty context and no prehash. A verifier
//! trusts only the `csp_pk` of the validated signed params and rebuilds the tuple itself.
use serde::de::{Error as _, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::sync::{Arc, OnceLock};
use thiserror::Error;

use wardens_crypto::{USER_PK_LEN, USER_SIG_LEN, UserPublicKey, UserVerifyingKey};

use crate::params::MAX_CENSUS_WEIGHT;
use crate::tags::sig as st;
use crate::{ElectionId, VoterId};

/// `eid (32) || voter_id (32) || weight u64 LE (8)`: the bytes a credential signs.
pub const CREDENTIAL_TUPLE_LEN: usize = 72;
/// The CSP's delivery format: the tuple, then the 3309-byte signature.
pub const CREDENTIAL_LEN: usize = CREDENTIAL_TUPLE_LEN + USER_SIG_LEN;

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum CredentialError {
    #[error("wrong length: expected {expected}, got {got}")]
    Length { expected: usize, got: usize },
    #[error("weight out of range")]
    InvalidWeight,
    #[error("credential is for another election")]
    WrongElection,
    #[error("credential is for another voter")]
    WrongVoter,
    #[error("bad signature")]
    BadSignature,
}

/// The bytes a credential signs.
pub fn credential_tuple(
    eid: &ElectionId,
    voter_id: &VoterId,
    weight: u64,
) -> [u8; CREDENTIAL_TUPLE_LEN] {
    let mut out = [0u8; CREDENTIAL_TUPLE_LEN];
    let (e, rest) = out.split_at_mut(32);
    let (v, w) = rest.split_at_mut(32);
    e.copy_from_slice(eid);
    v.copy_from_slice(voter_id);
    w.copy_from_slice(&weight.to_le_bytes());
    out
}

/// An election's CSP verifying key, always [`USER_PK_LEN`] bytes. It is decoded on its first
/// check and the clones share that decode, so an election's credentials share one.
#[derive(Clone)]
pub struct CspPublicKey {
    bytes: Box<[u8; USER_PK_LEN]>,
    decoded: Arc<OnceLock<UserVerifyingKey>>,
}

impl CspPublicKey {
    fn new(bytes: Box<[u8; USER_PK_LEN]>) -> CspPublicKey {
        CspPublicKey {
            bytes,
            decoded: Arc::default(),
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<CspPublicKey, CredentialError> {
        let key: [u8; USER_PK_LEN] = bytes.try_into().map_err(|_| CredentialError::Length {
            expected: USER_PK_LEN,
            got: bytes.len(),
        })?;
        Ok(CspPublicKey::new(Box::new(key)))
    }

    pub fn from_user_key(pk: &UserPublicKey) -> CspPublicKey {
        CspPublicKey::new(Box::new(*pk.as_array()))
    }

    pub fn as_bytes(&self) -> &[u8; USER_PK_LEN] {
        &self.bytes
    }

    /// True if both share one decoded key, as clones of one key do.
    pub fn shares_decode(&self, other: &CspPublicKey) -> bool {
        Arc::ptr_eq(&self.decoded, &other.decoded)
    }

    /// Checks `signature` over the tuple rebuilt from the caller's own `eid`, `voter_id` and
    /// `weight`; the weight must be in `1..=MAX_CENSUS_WEIGHT`.
    pub fn verify(
        &self,
        eid: &ElectionId,
        voter_id: &VoterId,
        weight: u64,
        signature: &[u8],
    ) -> Result<(), CredentialError> {
        if !(1..=MAX_CENSUS_WEIGHT).contains(&weight) {
            return Err(CredentialError::InvalidWeight);
        }
        let tuple = credential_tuple(eid, voter_id, weight);
        self.decoded
            .get_or_init(|| UserVerifyingKey::decode(&self.bytes))
            .verify(st::CSP_CREDENTIAL, &tuple, signature)
            .map_err(|_| CredentialError::BadSignature)
    }
}

impl PartialEq for CspPublicKey {
    fn eq(&self, other: &CspPublicKey) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for CspPublicKey {}

impl core::hash::Hash for CspPublicKey {
    fn hash<H: core::hash::Hasher>(&self, h: &mut H) {
        self.bytes.hash(h);
    }
}

impl core::fmt::Debug for CspPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let head: String = self
            .bytes
            .iter()
            .take(8)
            .map(|b| format!("{b:02x}"))
            .collect();
        write!(f, "CspPublicKey({head}..)")
    }
}

impl Serialize for CspPublicKey {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(self.bytes.as_slice())
    }
}

struct KeyVisitor;

impl<'de> Visitor<'de> for KeyVisitor {
    type Value = CspPublicKey;

    fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{USER_PK_LEN} bytes")
    }

    fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<CspPublicKey, E> {
        CspPublicKey::from_bytes(v).map_err(E::custom)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<CspPublicKey, A::Error> {
        let mut key = Box::new([0u8; USER_PK_LEN]);
        for (i, b) in key.iter_mut().enumerate() {
            *b = seq
                .next_element()?
                .ok_or_else(|| A::Error::invalid_length(i, &self))?;
        }
        if seq.next_element::<u8>()?.is_some() {
            return Err(A::Error::invalid_length(USER_PK_LEN + 1, &self));
        }
        Ok(CspPublicKey::new(key))
    }
}

impl<'de> Deserialize<'de> for CspPublicKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<CspPublicKey, D::Error> {
        d.deserialize_bytes(KeyVisitor)
    }
}

/// A credential as the CSP delivers it. It is identified by `(eid, voter_id)`, never by its
/// signature bytes: a retry may carry another valid signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credential {
    pub eid: ElectionId,
    pub voter_id: VoterId,
    pub weight: u64,
    pub signature: Vec<u8>,
}

impl Credential {
    /// `eid || voter_id || weight u64 LE || signature`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(CREDENTIAL_LEN);
        out.extend_from_slice(&credential_tuple(&self.eid, &self.voter_id, self.weight));
        out.extend_from_slice(&self.signature);
        out
    }

    /// Refuses any length other than [`CREDENTIAL_LEN`] and an out-of-range weight.
    pub fn from_bytes(bytes: &[u8]) -> Result<Credential, CredentialError> {
        let wrong_len = || CredentialError::Length {
            expected: CREDENTIAL_LEN,
            got: bytes.len(),
        };
        if bytes.len() != CREDENTIAL_LEN {
            return Err(wrong_len());
        }
        let (eid, rest) = bytes.split_at_checked(32).ok_or_else(wrong_len)?;
        let (voter_id, rest) = rest.split_at_checked(32).ok_or_else(wrong_len)?;
        let (weight, signature) = rest.split_at_checked(8).ok_or_else(wrong_len)?;
        let weight = u64::from_le_bytes(weight.try_into().map_err(|_| wrong_len())?);
        if !(1..=MAX_CENSUS_WEIGHT).contains(&weight) {
            return Err(CredentialError::InvalidWeight);
        }
        Ok(Credential {
            eid: eid.try_into().map_err(|_| wrong_len())?,
            voter_id: voter_id.try_into().map_err(|_| wrong_len())?,
            weight,
            signature: signature.to_vec(),
        })
    }

    /// Checks the expected `eid` and `voter_id`, then the signature; returns the weight. The
    /// verifier states what it expects instead of trusting the credential's fields.
    pub fn verify(
        &self,
        csp_pk: &CspPublicKey,
        eid: &ElectionId,
        voter_id: &VoterId,
    ) -> Result<u64, CredentialError> {
        if self.eid != *eid {
            return Err(CredentialError::WrongElection);
        }
        if self.voter_id != *voter_id {
            return Err(CredentialError::WrongVoter);
        }
        csp_pk.verify(eid, voter_id, self.weight, &self.signature)?;
        Ok(self.weight)
    }
}

#[cfg(test)]
mod tests {
    use rand::SeedableRng;
    use rand::rngs::ChaCha20Rng;
    use wardens_crypto::UserSigningKey;

    use super::*;
    use crate::wire::{decode, encode};

    fn key() -> UserSigningKey {
        UserSigningKey::from_seed(&[3; 32])
    }

    /// A `CspPublicKey` encodes as its bytes and decodes only from exactly `USER_PK_LEN` bytes.
    #[test]
    fn csp_key_serde_is_fixed_length() {
        let pk = CspPublicKey::from_user_key(&key().public_key());
        let bytes = encode(&pk).unwrap();
        assert_eq!(decode::<CspPublicKey>(&bytes).unwrap(), pk);
        assert_eq!(bytes, encode(&pk.as_bytes().to_vec()).unwrap());
        for len in [0, USER_PK_LEN - 1, USER_PK_LEN + 1] {
            let other = encode(&vec![7u8; len]).unwrap();
            assert!(decode::<CspPublicKey>(&other).is_err(), "{len}");
            assert_eq!(
                CspPublicKey::from_bytes(&vec![7u8; len]),
                Err(CredentialError::Length {
                    expected: USER_PK_LEN,
                    got: len
                })
            );
        }
    }

    /// Clones share one decode, made by the first check; an equal key parsed again does not, and
    /// the decoded key checks like the bytes.
    #[test]
    fn clones_share_the_decoded_key() {
        let sk = key();
        let pk = CspPublicKey::from_user_key(&sk.public_key());
        let (copy, parsed) = (pk.clone(), CspPublicKey::from_bytes(pk.as_bytes()).unwrap());
        assert!(copy.shares_decode(&pk) && !parsed.shares_decode(&pk));
        assert_eq!(parsed, pk);
        assert!(pk.decoded.get().is_none());
        let (eid, vid) = ([1u8; 32], [2u8; 32]);
        let sig = sk
            .sign(
                st::CSP_CREDENTIAL,
                &credential_tuple(&eid, &vid, 1),
                &mut ChaCha20Rng::seed_from_u64(2),
            )
            .unwrap();
        assert_eq!(copy.verify(&eid, &vid, 1, &sig), Ok(()));
        assert!(pk.decoded.get().is_some() && parsed.decoded.get().is_none());
        assert_eq!(pk.verify(&eid, &vid, 1, &sig), Ok(()));
        assert_eq!(
            pk.verify(&eid, &vid, 2, &sig),
            Err(CredentialError::BadSignature)
        );
    }

    /// The signature covers the tuple the verifier rebuilds: another eid, voter id or weight, or
    /// another key, fails.
    #[test]
    fn verify_rebuilds_the_tuple() {
        let sk = key();
        let pk = CspPublicKey::from_user_key(&sk.public_key());
        let (eid, vid) = ([1u8; 32], [2u8; 32]);
        let sig = sk
            .sign(
                st::CSP_CREDENTIAL,
                &credential_tuple(&eid, &vid, 5),
                &mut ChaCha20Rng::seed_from_u64(1),
            )
            .unwrap();
        assert_eq!(pk.verify(&eid, &vid, 5, &sig), Ok(()));
        let bad = Err(CredentialError::BadSignature);
        assert_eq!(pk.verify(&[9; 32], &vid, 5, &sig), bad);
        assert_eq!(pk.verify(&eid, &[9; 32], 5, &sig), bad);
        assert_eq!(pk.verify(&eid, &vid, 6, &sig), bad);
        assert_eq!(pk.verify(&eid, &vid, 5, &sig[1..]), bad);
        let other = CspPublicKey::from_user_key(&UserSigningKey::from_seed(&[4; 32]).public_key());
        assert_eq!(other.verify(&eid, &vid, 5, &sig), bad);
        for w in [0, MAX_CENSUS_WEIGHT + 1] {
            assert_eq!(
                pk.verify(&eid, &vid, w, &sig),
                Err(CredentialError::InvalidWeight)
            );
        }
        let c = Credential {
            eid,
            voter_id: vid,
            weight: 5,
            signature: sig,
        };
        assert_eq!(Credential::from_bytes(&c.to_bytes()), Ok(c.clone()));
        assert_eq!(c.verify(&pk, &eid, &vid), Ok(5));
        assert_eq!(
            c.verify(&pk, &[9; 32], &vid),
            Err(CredentialError::WrongElection)
        );
        assert_eq!(
            c.verify(&pk, &eid, &[9; 32]),
            Err(CredentialError::WrongVoter)
        );
    }
}
