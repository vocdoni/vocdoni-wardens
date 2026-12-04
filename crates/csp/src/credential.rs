//! Credentials: an ML-DSA-65 signature over `eid || voter_id || weight`.
use rand_core::CryptoRng;
use wardens_crypto::{CryptoError, USER_PK_LEN, USER_SIG_LEN, UserPublicKey, UserSigningKey};

use crate::condition::{ElectionId, MAX_WEIGHT, VoterId};

/// Signature tag of a credential.
pub const CREDENTIAL_TAG: &str = "csp-credential";
/// Hash tag of the per-identity store key.
pub const IDENTITY_TAG: &str = "csp-identity";
/// `eid(32) || voter_id(32) || weight u64 LE(8) || signature(3309)`.
pub const CREDENTIAL_LEN: usize = 32 + 32 + 8 + USER_SIG_LEN;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    #[error("credential is for another election")]
    WrongElection,
    #[error("credential is for another voter")]
    WrongVoter,
    #[error("weight out of range")]
    InvalidWeight,
    #[error("bad signature")]
    BadSignature,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    #[error("wrong length: expected {expected}, got {got}")]
    Length { expected: usize, got: usize },
    #[error("weight out of range")]
    InvalidWeight,
}

/// `eid (32) || voter_id (32) || weight u64 LE (8)`: the bytes a credential signs.
pub const CREDENTIAL_TUPLE_LEN: usize = 72;

pub fn credential_tuple(
    eid: &ElectionId,
    voter_id: &VoterId,
    weight: u64,
) -> [u8; CREDENTIAL_TUPLE_LEN] {
    let mut out = [0u8; CREDENTIAL_TUPLE_LEN];
    out[..32].copy_from_slice(eid);
    out[32..64].copy_from_slice(voter_id);
    out[64..].copy_from_slice(&weight.to_le_bytes());
    out
}

/// The CSP signing key. Debug is redacted; the seed is zeroized by ml-dsa.
pub struct CspSigningKey(UserSigningKey);

impl CspSigningKey {
    pub fn from_seed(seed: &[u8; 32]) -> CspSigningKey {
        CspSigningKey(UserSigningKey::from_seed(seed))
    }

    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> CspSigningKey {
        CspSigningKey(UserSigningKey::generate(rng))
    }

    pub fn public_key(&self) -> CspPublicKey {
        CspPublicKey(self.0.public_key())
    }

    /// Signs without checking the weight range (the caller does).
    pub(crate) fn sign_credential<R: CryptoRng + ?Sized>(
        &self,
        eid: &ElectionId,
        voter_id: &VoterId,
        weight: u64,
        rng: &mut R,
    ) -> Result<Credential, CryptoError> {
        let tuple = credential_tuple(eid, voter_id, weight);
        let signature = self.0.sign(CREDENTIAL_TAG, &tuple, rng)?;
        Ok(Credential {
            eid: *eid,
            voter_id: *voter_id,
            weight,
            signature,
        })
    }
}

impl core::fmt::Debug for CspSigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CspSigningKey(<redacted>)")
    }
}

/// The CSP public key a verifier configures as its trust anchor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CspPublicKey(UserPublicKey);

impl CspPublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<CspPublicKey, DecodeError> {
        UserPublicKey::from_bytes(bytes)
            .map(CspPublicKey)
            .map_err(|_| DecodeError::Length {
                expected: USER_PK_LEN,
                got: bytes.len(),
            })
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

/// A credential is identified by `(eid, voter_id)`, never by its signature bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credential {
    pub eid: ElectionId,
    pub voter_id: VoterId,
    pub weight: u64,
    pub signature: Vec<u8>,
}

fn weight_in_range(weight: u64) -> bool {
    (1..=MAX_WEIGHT).contains(&weight)
}

impl Credential {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(CREDENTIAL_LEN);
        out.extend_from_slice(&self.eid);
        out.extend_from_slice(&self.voter_id);
        out.extend_from_slice(&self.weight.to_le_bytes());
        out.extend_from_slice(&self.signature);
        out
    }

    /// Rejects any length other than `CREDENTIAL_LEN` and an out-of-range weight.
    pub fn from_bytes(bytes: &[u8]) -> Result<Credential, DecodeError> {
        let wrong_len = || DecodeError::Length {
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
        if !weight_in_range(weight) {
            return Err(DecodeError::InvalidWeight);
        }
        Ok(Credential {
            eid: eid.try_into().map_err(|_| wrong_len())?,
            voter_id: voter_id.try_into().map_err(|_| wrong_len())?,
            weight,
            signature: signature.to_vec(),
        })
    }

    /// Checks the expected eid and voter_id, the weight range, then the signature; returns the
    /// weight. The verifier states what it expects instead of trusting the credential's fields.
    pub fn verify(
        &self,
        csp_pk: &CspPublicKey,
        eid: &ElectionId,
        voter_id: &VoterId,
    ) -> Result<u64, VerifyError> {
        if self.eid != *eid {
            return Err(VerifyError::WrongElection);
        }
        if self.voter_id != *voter_id {
            return Err(VerifyError::WrongVoter);
        }
        if !weight_in_range(self.weight) {
            return Err(VerifyError::InvalidWeight);
        }
        let tuple = credential_tuple(&self.eid, &self.voter_id, self.weight);
        csp_pk
            .0
            .verify(CREDENTIAL_TAG, &tuple, &self.signature)
            .map_err(|_| VerifyError::BadSignature)?;
        Ok(self.weight)
    }
}

#[cfg(test)]
mod tests {
    use rand::SeedableRng;
    use rand::rngs::ChaCha20Rng;

    use wardens_crypto::h;

    use super::*;

    const EID: ElectionId = [0x11; 32];
    const VID: VoterId = [0x22; 32];

    fn key(b: u8) -> CspSigningKey {
        CspSigningKey::from_seed(&[b; 32])
    }

    fn sign(k: &CspSigningKey, weight: u64) -> Credential {
        k.sign_credential(&EID, &VID, weight, &mut ChaCha20Rng::seed_from_u64(1))
            .unwrap()
    }

    #[test]
    fn sign_then_verify_returns_weight() {
        let k = key(1);
        let c = sign(&k, 7);
        assert_eq!(c.signature.len(), USER_SIG_LEN);
        assert_eq!(c.verify(&k.public_key(), &EID, &VID), Ok(7));
        let back = Credential::from_bytes(&c.to_bytes()).unwrap();
        assert_eq!(back, c);
        assert_eq!(back.verify(&k.public_key(), &EID, &VID), Ok(7));
    }

    #[test]
    fn verify_rejections() {
        let k = key(1);
        let pk = k.public_key();
        let c = sign(&k, 7);
        assert_eq!(
            c.verify(&pk, &[0x12; 32], &VID),
            Err(VerifyError::WrongElection)
        );
        assert_eq!(
            c.verify(&pk, &EID, &[0x23; 32]),
            Err(VerifyError::WrongVoter)
        );
        assert_eq!(
            c.verify(&key(2).public_key(), &EID, &VID),
            Err(VerifyError::BadSignature)
        );
        let mut flipped = c.clone();
        flipped.signature[100] ^= 1;
        assert_eq!(
            flipped.verify(&pk, &EID, &VID),
            Err(VerifyError::BadSignature)
        );
        let mut short = c.clone();
        short.signature.pop();
        assert_eq!(
            short.verify(&pk, &EID, &VID),
            Err(VerifyError::BadSignature)
        );
        // A validly signed but out-of-range weight is refused before the signature check.
        for w in [0, MAX_WEIGHT + 1, u64::MAX] {
            assert_eq!(
                sign(&k, w).verify(&pk, &EID, &VID),
                Err(VerifyError::InvalidWeight)
            );
        }
        // The maximum weight is valid.
        assert_eq!(sign(&k, MAX_WEIGHT).verify(&pk, &EID, &VID), Ok(MAX_WEIGHT));
        // A weight swapped after signing breaks the signature.
        let mut swapped = c;
        swapped.weight = 8;
        assert_eq!(
            swapped.verify(&pk, &EID, &VID),
            Err(VerifyError::BadSignature)
        );
    }

    #[test]
    fn v1_digest_signature_is_rejected() {
        let k = key(1);
        let digest = h(CREDENTIAL_TAG, &[&EID, &VID, &7u64.to_le_bytes()]);
        let signature =
            k.0.sign(CREDENTIAL_TAG, &digest, &mut ChaCha20Rng::seed_from_u64(1))
                .unwrap();
        let c = Credential {
            eid: EID,
            voter_id: VID,
            weight: 7,
            signature,
        };
        assert_eq!(
            c.verify(&k.public_key(), &EID, &VID),
            Err(VerifyError::BadSignature)
        );
    }

    #[test]
    fn signature_does_not_cover_another_weight() {
        let k = key(1);
        let mut c = sign(&k, 7);
        c.weight = 8;
        assert_eq!(
            c.verify(&k.public_key(), &EID, &VID),
            Err(VerifyError::BadSignature)
        );
    }

    #[test]
    fn from_bytes_rejects_every_wrong_length() {
        let good = sign(&key(1), 7).to_bytes();
        assert_eq!(good.len(), CREDENTIAL_LEN);
        assert!(Credential::from_bytes(&good).is_ok());
        for len in (0..=CREDENTIAL_LEN + 1).filter(|l| *l != CREDENTIAL_LEN) {
            let mut b = good.clone();
            b.resize(len, 0);
            assert_eq!(
                Credential::from_bytes(&b),
                Err(DecodeError::Length {
                    expected: CREDENTIAL_LEN,
                    got: len
                })
            );
        }
    }

    #[test]
    fn from_bytes_rejects_out_of_range_weight() {
        let mut b = sign(&key(1), 7).to_bytes();
        for w in [0u64, MAX_WEIGHT + 1, u64::MAX] {
            b[64..72].copy_from_slice(&w.to_le_bytes());
            assert_eq!(Credential::from_bytes(&b), Err(DecodeError::InvalidWeight));
        }
        b[64..72].copy_from_slice(&MAX_WEIGHT.to_le_bytes());
        assert!(Credential::from_bytes(&b).is_ok());
    }

    #[test]
    fn public_key_from_bytes_checks_length() {
        let pk = key(1).public_key();
        assert_eq!(CspPublicKey::from_bytes(pk.as_bytes()).unwrap(), pk);
        assert_eq!(
            CspPublicKey::from_bytes(&[0; 10]),
            Err(DecodeError::Length {
                expected: USER_PK_LEN,
                got: 10
            })
        );
    }

    #[test]
    fn signing_key_debug_is_redacted() {
        let k = CspSigningKey::from_seed(&[0xAB; 32]);
        let s = format!("{k:?}");
        assert!(!s.contains("abab") && !s.contains("171, 171"), "{s}");
        assert!(!s.to_lowercase().contains("ab, ab"), "{s}");
    }
}
